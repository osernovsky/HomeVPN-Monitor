// Package monitor schedules VPN checks over the current local subscription.
package monitor

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/monitorconfig"
	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

const (
	DefaultInterval    = 5 * time.Minute
	DefaultParallelism = 3
	DefaultTimeout     = 10 * time.Second
	DefaultControlURL  = "https://yandex.ru/internet/"
	DefaultVPNURL      = "https://youtube.com/"
	writeTimeout       = 6 * time.Second
	settingsPoll       = 2 * time.Second
)

type Settings struct {
	Subscription string
	ControlURL   string
	VPNURL       string
	Interval     time.Duration
	Parallelism  int
	Timeout      time.Duration
}

type Error string

func (e Error) Error() string { return string(e) }

const (
	ErrSettings     Error = "invalid_settings"
	ErrPrune        Error = "sqlite_prune"
	ErrNodes        Error = "sqlite_nodes"
	ErrSubscription Error = "subscription_not_found"
	ErrRecord       Error = "sqlite_record"
	ErrReport       Error = "report_output"
)

type Store interface {
	ActiveNodes(context.Context, string) ([]subscription.Node, error)
	NodeActive(context.Context, string, string) (bool, error)
	RecordCheck(context.Context, string, string, string, storage.Check) error
	PruneChecks(context.Context, time.Time) (int64, error)
}

type Engine interface {
	Health(context.Context) probe.Code
	Validate(context.Context, vless.Outbound) probe.Code
	VPN(context.Context, vless.Outbound, *url.URL, bool) probe.Result
}

// Summary is safe to publish. It contains counts and fixed diagnostic codes only.
type Summary struct {
	Status         string         `json:"status"`
	Active         int            `json:"active"`
	Checked        int            `json:"checked"`
	Success        int            `json:"success"`
	Failure        int            `json:"failure"`
	Unsupported    int            `json:"unsupported"`
	Skipped        int            `json:"skipped"`
	Cancelled      int            `json:"cancelled"`
	Infrastructure int            `json:"infrastructure"`
	Stored         int            `json:"stored"`
	Pruned         int64          `json:"pruned_measurements"`
	DurationMS     int64          `json:"duration_ms"`
	MissedCycles   int64          `json:"missed_cycles"`
	ControlError   probe.Code     `json:"control_error,omitempty"`
	ControlRecheck probe.Code     `json:"control_recheck_error,omitempty"`
	Rechecked      bool           `json:"control_rechecked"`
	Categories     map[string]int `json:"categories,omitempty"`
}

type Monitor struct {
	settings Settings
	store    Store
	engine   Engine
	control  *url.URL
	vpn      *url.URL
	direct   func(context.Context, *url.URL) probe.Result
	now      func() time.Time
	wait     func(context.Context, time.Time) bool
}

func New(settings Settings, store Store, engine Engine) (*Monitor, error) {
	m := &Monitor{
		store: store, engine: engine,
		direct: func(ctx context.Context, target *url.URL) probe.Result { return probe.Direct(ctx, target, nil) },
		now:    time.Now, wait: waitUntil,
	}
	if err := m.install(settings); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Monitor) install(settings Settings) error {
	if strings.TrimSpace(settings.Subscription) == "" || settings.Interval <= 0 || settings.Timeout <= 0 || settings.Parallelism <= 0 {
		return ErrSettings
	}
	control, err := parseTarget(settings.ControlURL)
	if err != nil {
		return err
	}
	vpn, err := parseTarget(settings.VPNURL)
	if err != nil {
		return err
	}
	settings.ControlURL, settings.VPNURL = control.String(), vpn.String()
	m.settings, m.control, m.vpn = settings, control, vpn
	return nil
}

func parseTarget(raw string) (*url.URL, error) {
	normalized, err := storage.NormalizeTarget(raw)
	if err != nil {
		return nil, ErrSettings
	}
	target, err := url.Parse(normalized)
	if err != nil {
		return nil, ErrSettings
	}
	return target, nil
}

// Run executes the first cycle immediately. Future cycles are aligned to the
// startup time. Ticks that expire during a cycle are counted and discarded.
func (m *Monitor) Run(ctx context.Context, once bool, emit func(Summary) error) error {
	return m.RunConfigured(ctx, once, nil, emit)
}

type Configuration interface {
	Load() (monitorconfig.Document, error)
	Confirm(monitorconfig.Confirmation)
}

// RunConfigured changes effective settings only when no cycle is in flight.
// The old interval accounts for missed ticks while that cycle was running.
func (m *Monitor) RunConfigured(ctx context.Context, once bool, source Configuration, emit func(Summary) error) error {
	revision := ""
	if source != nil {
		var err error
		revision, err = m.reload(source, revision, true)
		if err != nil {
			return err
		}
	}
	start := m.now()
	for ctx.Err() == nil {
		interval := m.settings.Interval
		summary, code := m.cycle(ctx)
		var next time.Time
		if !once {
			next, summary.MissedCycles = nextCycle(start.Add(interval), m.now(), interval)
		}
		if emit(summary) != nil {
			if code != "" {
				return code
			}
			return ErrReport
		}
		if code != "" {
			return code
		}
		if once || ctx.Err() != nil {
			return nil
		}
		if source == nil {
			if !m.wait(ctx, next) {
				return nil
			}
		} else {
			revision, next = m.reconsider(source, revision, start, next)
			for m.now().Before(next) {
				until := m.now().Add(settingsPoll)
				if next.Before(until) {
					until = next
				}
				if !m.wait(ctx, until) {
					return nil
				}
				revision, next = m.reconsider(source, revision, start, next)
			}
		}
		start = next
	}
	return nil
}

func (m *Monitor) reconsider(source Configuration, revision string, start, next time.Time) (string, time.Time) {
	previous := m.settings.Interval
	revision, _ = m.reload(source, revision, false)
	if previous != m.settings.Interval {
		// If the shorter interval is already due, start once now. A settings
		// change never queues ticks that did not exist in the old schedule.
		next = start.Add(m.settings.Interval)
		if now := m.now(); next.Before(now) {
			next = now
		}
	}
	return revision, next
}

func (m *Monitor) reload(source Configuration, revision string, startup bool) (string, error) {
	doc, err := source.Load()
	if errors.Is(err, monitorconfig.ErrMissing) && revision == "" {
		err = nil // The launch arguments are effective until the first save.
	}
	if err == nil && doc.Revision != revision {
		settings := doc.Settings
		err = m.install(Settings{
			Subscription: m.settings.Subscription, ControlURL: settings.ControlURL, VPNURL: settings.VPNURL,
			Interval: settings.Interval, Timeout: settings.Timeout, Parallelism: settings.Parallelism,
		})
		if err == nil {
			revision = doc.Revision
		}
	}
	var code monitorconfig.Error
	if err != nil && !errors.As(err, &code) {
		code = monitorconfig.ErrInvalid
	}
	if startup && code != "" {
		// A corrupt saved file at startup cannot supply a known-good snapshot.
		return revision, code
	}
	source.Confirm(monitorconfig.Confirmation{
		Subscription: m.settings.Subscription, Revision: revision, ReloadError: code,
		Settings: monitorconfig.Settings{
			Interval: m.settings.Interval, Parallelism: m.settings.Parallelism, Timeout: m.settings.Timeout,
			ControlURL: m.settings.ControlURL, VPNURL: m.settings.VPNURL,
		},
	})
	return revision, nil
}

func nextCycle(next, finished time.Time, interval time.Duration) (time.Time, int64) {
	if !next.Before(finished) {
		return next, 0
	}
	delay := finished.Sub(next)
	missed := int64(delay / interval)
	if remaining := delay % interval; remaining != 0 {
		return finished.Add(interval - remaining), missed + 1
	}
	return finished, missed
}

func waitUntil(ctx context.Context, next time.Time) bool {
	timer := time.NewTimer(time.Until(next))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
