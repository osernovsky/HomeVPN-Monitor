// Package monitor schedules VPN checks over the current local subscription.
package monitor

import (
	"context"
	"net/url"
	"strings"
	"time"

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
	if strings.TrimSpace(settings.Subscription) == "" || settings.Interval <= 0 || settings.Timeout <= 0 || settings.Parallelism <= 0 {
		return nil, ErrSettings
	}
	control, err := parseTarget(settings.ControlURL)
	if err != nil {
		return nil, err
	}
	vpn, err := parseTarget(settings.VPNURL)
	if err != nil {
		return nil, err
	}
	return &Monitor{
		settings: settings, store: store, engine: engine, control: control, vpn: vpn,
		direct: func(ctx context.Context, target *url.URL) probe.Result { return probe.Direct(ctx, target, nil) },
		now:    time.Now, wait: waitUntil,
	}, nil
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
	next := m.now()
	for ctx.Err() == nil {
		summary, code := m.cycle(ctx)
		if !once {
			next, summary.MissedCycles = nextCycle(next.Add(m.settings.Interval), m.now(), m.settings.Interval)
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
		if once || !m.wait(ctx, next) {
			return nil
		}
	}
	return nil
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
