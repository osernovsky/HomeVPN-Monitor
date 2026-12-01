package monitor

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/monitorconfig"
	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

type changingStore struct {
	fakeStore
	observedTargets []string
}

func (s *changingStore) RecordCheck(_ context.Context, _, _, target string, _ storage.Check) error {
	s.observedTargets = append(s.observedTargets, target)
	return nil
}

func configuredFixture(t *testing.T) (string, *monitorconfig.Watcher) {
	t.Helper()
	dir, err := os.MkdirTemp("", "hvm-monitor-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	lease, err := monitorconfig.StartWatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Close)
	return dir, lease
}

func TestSettingsTakeEffectBetweenCyclesAndReschedule(t *testing.T) {
	dir, watcher := configuredFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type probeStart struct {
		target string
		budget time.Duration
	}
	started := make(chan probeStart, 2)
	release := make(chan struct{})
	store := &changingStore{fakeStore: fakeStore{nodes: fixtureNodes(2)}}
	initial := fixtureSettings()
	initial.Parallelism = 1
	m := newFixtureMonitor(t, initial, store, fakeEngine{
		run: func(ctx context.Context, _ vless.Outbound, target *url.URL, _ bool) probe.Result {
			deadline, _ := ctx.Deadline()
			started <- probeStart{target.String(), time.Until(deadline)}
			select {
			case <-release:
				return probe.Result{Attempted: true, Latency: time.Millisecond}
			case <-ctx.Done():
				return probe.Result{Code: probe.Cancelled}
			}
		},
	})
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var clock atomic.Int64
	clock.Store(start.UnixNano())
	m.now = func() time.Time { return time.Unix(0, clock.Load()).UTC() }
	m.wait = func(ctx context.Context, next time.Time) bool {
		clock.Store(next.UnixNano())
		return ctx.Err() == nil
	}
	var cycles int
	done := make(chan error, 1)
	go func() {
		done <- m.RunConfigured(ctx, false, watcher, func(Summary) error {
			cycles++
			if cycles == 3 {
				cancel()
			}
			return nil
		})
	}()
	live := func() monitorconfig.Confirmation {
		t.Helper()
		got, err := monitorconfig.Live(t.Context(), dir, initial.Subscription)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	checkProbe := func(target string, timeout time.Duration) {
		t.Helper()
		p := receive(t, started)
		if p.target != target || p.budget > timeout || p.budget < timeout-2*time.Second {
			t.Fatal("a probe did not use this cycle's target and timeout")
		}
	}
	allowProbe := func() {
		t.Helper()
		select {
		case release <- struct{}{}:
		case <-time.After(5 * time.Second):
			t.Fatal("a probe didn't accept completion")
		}
	}

	checkProbe(initial.VPNURL, initial.Timeout)
	if got := live(); got.Revision != "" || got.Settings.Parallelism != 1 {
		t.Fatal("startup options were not confirmed")
	}
	next := monitorconfig.Settings{
		Interval: time.Minute, Parallelism: 2, Timeout: 4 * time.Second,
		ControlURL: "https://new-control.example.invalid/", VPNURL: "https://new-vpn.example.invalid/path?q=fixture",
	}
	doc, err := monitorconfig.Save(dir, "", next)
	if err != nil {
		t.Fatal(err)
	}
	if got := live(); got.Revision != "" || got.Settings.VPNURL != initial.VPNURL {
		t.Fatal("saved settings were confirmed during an active cycle")
	}
	select {
	case <-started:
		t.Fatal("parallelism changed before the cycle completed")
	default:
	}
	allowProbe()
	checkProbe(initial.VPNURL, initial.Timeout)
	allowProbe()
	// Both nodes must start before either is released under the new limit.
	checkProbe(next.VPNURL, next.Timeout)
	checkProbe(next.VPNURL, next.Timeout)
	if got := live(); got.Revision != doc.Revision || got.Settings != next {
		t.Fatal("the cycle did not confirm the entire new revision")
	}
	if err := os.WriteFile(filepath.Join(dir, "monitor-settings.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	allowProbe()
	allowProbe()
	checkProbe(next.VPNURL, next.Timeout)
	checkProbe(next.VPNURL, next.Timeout)
	if got := live(); got.Revision != doc.Revision || got.Settings != next || got.ReloadError != monitorconfig.ErrInvalid {
		t.Fatal("a corrupt reload did not preserve the last valid settings")
	}
	allowProbe()
	allowProbe()
	if err := receive(t, done); err != nil {
		t.Fatal(err)
	}
	if len(store.pruneTimes) != 3 || store.pruneTimes[0] != start ||
		store.pruneTimes[1] != start.Add(time.Minute) || store.pruneTimes[2] != start.Add(2*time.Minute) {
		t.Fatal("the new interval did not reschedule the next cycle")
	}
	for i, target := range store.observedTargets {
		if i < 2 && target != initial.VPNURL || i >= 2 && target != next.VPNURL {
			t.Fatal("results were stored for a different cycle's target")
		}
	}
	if len(store.observedTargets) != 6 {
		t.Fatal("a cycle lost a completed check")
	}
}

func TestStartupUsesSavedSettingsAndRejectsUnreadableFile(t *testing.T) {
	dir, watcher := configuredFixture(t)
	initial := fixtureSettings()
	next := monitorconfig.Settings{
		Interval: 3 * time.Minute, Parallelism: 5, Timeout: 8 * time.Second,
		ControlURL: "https://saved-control.example.invalid/", VPNURL: "https://saved-vpn.example.invalid/",
	}
	doc, err := monitorconfig.Save(dir, "", next)
	if err != nil {
		t.Fatal(err)
	}
	m := newFixtureMonitor(t, initial, &fakeStore{}, fakeEngine{})
	m.direct = func(_ context.Context, target *url.URL) probe.Result {
		if target.String() != next.ControlURL {
			t.Error("startup probed the bootstrap target instead of the saved one")
		}
		return probe.Result{Code: probe.HTTPSRequest}
	}
	if err := m.RunConfigured(t.Context(), true, watcher, func(Summary) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got, err := monitorconfig.Live(t.Context(), dir, initial.Subscription); err != nil || got.Revision != doc.Revision {
		t.Fatal("startup did not read and confirm the saved revision")
	}
	if err := os.WriteFile(filepath.Join(dir, "monitor-settings.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := newFixtureMonitor(t, initial, &fakeStore{}, fakeEngine{})
	if err := other.RunConfigured(t.Context(), true, watcher, func(Summary) error {
		t.Error("an invalid initial file allowed a cycle")
		return nil
	}); !errors.Is(err, monitorconfig.ErrInvalid) {
		t.Fatal("invalid startup did not get a fixed diagnostic")
	}
}
