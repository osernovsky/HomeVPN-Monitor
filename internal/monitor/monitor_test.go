package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

type fakeStore struct {
	nodes      []subscription.Node
	recordings map[string]storage.Check
	pruneTimes []time.Time
	pruneErr   error
	writeErr   error
}

func (s *fakeStore) ActiveNodes(context.Context, string) ([]subscription.Node, error) {
	return s.nodes, nil
}
func (s *fakeStore) NodeActive(context.Context, string, string) (bool, error) { return true, nil }
func (s *fakeStore) RecordCheck(ctx context.Context, _, id, target string, check storage.Check) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	if ctx.Err() != nil || target != "https://vpn.example.invalid/" {
		return errors.New("invalid fixture record")
	}
	if s.recordings == nil {
		s.recordings = make(map[string]storage.Check)
	}
	s.recordings[id] = check
	return nil
}
func (s *fakeStore) PruneChecks(_ context.Context, now time.Time) (int64, error) {
	s.pruneTimes = append(s.pruneTimes, now)
	return 1, s.pruneErr
}

type fakeEngine struct {
	coreCode probe.Code
	validate func(context.Context, vless.Outbound) probe.Code
	run      func(context.Context, vless.Outbound, *url.URL, bool) probe.Result
}

func (e fakeEngine) Health(context.Context) probe.Code { return e.coreCode }
func (e fakeEngine) Validate(ctx context.Context, out vless.Outbound) probe.Code {
	if e.validate != nil {
		return e.validate(ctx, out)
	}
	return probe.OK
}
func (e fakeEngine) VPN(ctx context.Context, out vless.Outbound, target *url.URL, redirect bool) probe.Result {
	return e.run(ctx, out, target, redirect)
}

func fixtureNodes(count int) []subscription.Node {
	nodes := make([]subscription.Node, 0, count)
	for i := range count {
		nodes = append(nodes, subscription.Node{
			ID: fmt.Sprint(i), Active: true, Supported: true,
			URI: fmt.Sprintf("vless://synthetic-private-id@node%d.example.invalid:443?type=ws&security=tls", i),
		})
	}
	return nodes
}

func fixtureSettings() Settings {
	return Settings{
		Subscription: "private-fixture", Interval: DefaultInterval, Parallelism: DefaultParallelism, Timeout: DefaultTimeout,
		ControlURL: "https://control.example.invalid/", VPNURL: "https://vpn.example.invalid/",
	}
}

func newFixtureMonitor(t *testing.T, settings Settings, store Store, engine Engine) *Monitor {
	t.Helper()
	m, err := New(settings, store, engine)
	if err != nil {
		t.Fatal(err)
	}
	m.direct = func(_ context.Context, _ *url.URL) probe.Result { return probe.Result{Attempted: true} }
	return m
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("fixture did not reach its next step")
		var zero T
		return zero
	}
}

func TestFirstCyclePeriodicStartsAndExpiredTicks(t *testing.T) {
	store := &fakeStore{nodes: fixtureNodes(3)}
	m := newFixtureMonitor(t, fixtureSettings(), store, fakeEngine{})
	start := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	now := start
	m.now = func() time.Time { return now }
	var waited []time.Time
	m.wait = func(ctx context.Context, next time.Time) bool {
		if ctx.Err() != nil {
			return false
		}
		waited = append(waited, next)
		now = next
		return true
	}
	intervals := []time.Duration{12 * time.Minute, time.Minute, 0}
	var summaries []Summary
	m.direct = func(_ context.Context, u *url.URL) probe.Result {
		if u.Hostname() != "control.example.invalid" {
			t.Fatal("direct control used the VPN target")
		}
		now = now.Add(intervals[len(summaries)])
		return probe.Result{Code: probe.HTTPSRequest}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := m.Run(ctx, false, func(summary Summary) error {
		summaries = append(summaries, summary)
		if len(summaries) == len(intervals) {
			cancel()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(summaries) != 3 || len(waited) != 2 || len(store.pruneTimes) != len(summaries) ||
		store.pruneTimes[0] != start || waited[0] != start.Add(15*time.Minute) || waited[1] != start.Add(20*time.Minute) ||
		summaries[0].MissedCycles != 2 || summaries[1].MissedCycles != 0 {
		t.Fatal("the scheduler replayed expired ticks or failed to run periodic pruning")
	}
	for _, summary := range summaries {
		if summary.Status != "skipped" || summary.Checked != 0 || summary.Skipped != 3 || summary.Pruned != 1 || summary.Failure != 0 {
			t.Fatalf("bad control result affected VPN observations: %+v", summary)
		}
	}
	if len(store.recordings) != 0 {
		t.Fatal("global control failures should leave node histories intact")
	}
}

func TestParallelismAndOneCycle(t *testing.T) {
	settings := fixtureSettings()
	settings.Parallelism = 2
	store := &fakeStore{nodes: fixtureNodes(5)}
	var active, peak atomic.Int32
	started, release := make(chan struct{}, 5), make(chan struct{}, 5)
	var validated int
	m := newFixtureMonitor(t, settings, store, fakeEngine{
		validate: func(ctx context.Context, _ vless.Outbound) probe.Code {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("validation must have a deadline")
			}
			validated++
			return probe.OK
		},
		run: func(ctx context.Context, _ vless.Outbound, target *url.URL, redirect bool) probe.Result {
			if validated != 5 || target.Hostname() != "vpn.example.invalid" || !redirect {
				t.Error("VPN probes must start after validation and use the configured target")
			}
			if _, ok := ctx.Deadline(); !ok {
				t.Error("VPN probe must have a deadline")
			}
			n := active.Add(1)
			for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
			}
			defer active.Add(-1)
			started <- struct{}{}
			select {
			case <-release:
				return probe.Result{Attempted: true, Latency: time.Millisecond}
			case <-ctx.Done():
				return probe.Result{Code: probe.Cancelled}
			}
		},
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	summaries, done := make(chan Summary, 1), make(chan error, 1)
	go func() { done <- m.Run(ctx, true, func(s Summary) error { summaries <- s; return nil }) }()
	receive(t, started)
	receive(t, started)
	release <- struct{}{}
	for range 3 {
		receive(t, started)
		release <- struct{}{}
	}
	release <- struct{}{}
	if err := receive(t, done); err != nil {
		t.Fatal(err)
	}
	s := receive(t, summaries)
	if peak.Load() != 2 || active.Load() != 0 || s.Active != 5 || s.Checked != 5 || s.Success != 5 || s.Stored != 5 || s.MissedCycles != 0 {
		t.Fatalf("wrong concurrency or summary: peak %d, %+v", peak.Load(), s)
	}
}

func TestOutcomesAndMassFailureRecheck(t *testing.T) {
	for _, recheck := range []probe.Code{probe.OK, probe.Timeout} {
		t.Run(fmt.Sprintf("recheck_%q", recheck), func(t *testing.T) {
			store := &fakeStore{nodes: fixtureNodes(7)}
			store.nodes[0].Supported = false
			checks := map[string]probe.Result{
				"node2.example.invalid": {Attempted: true, Latency: time.Millisecond},
				"node3.example.invalid": {Attempted: true, Code: probe.HTTPStatus},
				"node4.example.invalid": {Attempted: true, Code: probe.Timeout},
				"node5.example.invalid": {Attempted: true, Code: probe.TLS},
				"node6.example.invalid": {Code: probe.XrayStart},
			}
			m := newFixtureMonitor(t, fixtureSettings(), store, fakeEngine{
				validate: func(_ context.Context, out vless.Outbound) probe.Code {
					if out.Settings.Address == "node1.example.invalid" {
						return probe.XrayConfig
					}
					return probe.OK
				},
				run: func(_ context.Context, out vless.Outbound, _ *url.URL, _ bool) probe.Result {
					result, ok := checks[out.Settings.Address]
					if !ok {
						t.Error("unsupported node reached VPN probe")
					}
					return result
				},
			})
			var controls int
			m.direct = func(context.Context, *url.URL) probe.Result {
				controls++
				if controls == 1 {
					return probe.Result{}
				}
				return probe.Result{Code: recheck}
			}
			s, errCode := m.cycle(t.Context())
			if errCode != "" || controls != 2 || !s.Rechecked || s.ControlRecheck != recheck || s.Checked != 4 || s.Success != 1 || s.Unsupported != 1 || s.Stored != 6 || s.Skipped != 1 {
				t.Fatalf("wrong summary: %+v, %q", s, errCode)
			}
			if _, recorded := store.recordings["0"]; recorded || store.recordings["1"].ErrorCategory != storage.CategoryXrayConfig ||
				store.recordings["3"].Outcome != storage.Failure || store.recordings["6"].Outcome != storage.Infrastructure {
				t.Fatal("configuration errors, confirmed HTTP failures and engine errors must remain distinct")
			}
			if recheck == probe.OK {
				if s.Failure != 3 || s.Infrastructure != 1 || store.recordings["4"].ErrorCategory != storage.CategoryTimeout || store.recordings["5"].ErrorCategory != storage.CategoryTLS {
					t.Fatal("valid network failures were lost")
				}
			} else if s.Failure != 1 || s.Infrastructure != 3 || store.recordings["4"].ErrorCategory != storage.CategoryControl || store.recordings["5"].Outcome != storage.Infrastructure {
				t.Fatal("ambiguous failures should be excluded after a failed control recheck")
			}
			output, err := json.Marshal(s)
			if err != nil || bytes.Contains(output, []byte("example.invalid")) || bytes.Contains(output, []byte("private")) || bytes.Contains(output, []byte("vless://")) {
				t.Fatal("cycle summary contains private fixture data")
			}
		})
	}
}

func TestMissingXraySkipsNodes(t *testing.T) {
	store := &fakeStore{nodes: fixtureNodes(2)}
	m := newFixtureMonitor(t, fixtureSettings(), store, fakeEngine{coreCode: probe.XrayMissing})
	summary, code := m.cycle(t.Context())
	if code != "" || summary.Status != "skipped" || summary.Skipped != 2 || summary.Categories["xray_missing"] != 1 || len(store.recordings) != 0 {
		t.Fatalf("missing core should skip the cycle: %+v, %q", summary, code)
	}
}

func TestLocalValidationTimeoutIsInfrastructure(t *testing.T) {
	store := &fakeStore{nodes: fixtureNodes(1)}
	m := newFixtureMonitor(t, fixtureSettings(), store, fakeEngine{
		validate: func(context.Context, vless.Outbound) probe.Code { return probe.Timeout },
		run: func(context.Context, vless.Outbound, *url.URL, bool) probe.Result {
			t.Error("an unvalidated node reached the HTTPS probe")
			return probe.Result{}
		},
	})
	summary, code := m.cycle(t.Context())
	check := store.recordings["0"]
	if code != "" || summary.Checked != 0 || summary.Failure != 0 || summary.Infrastructure != 1 ||
		check.Outcome != storage.Infrastructure || check.ErrorCategory != storage.CategoryXrayValidate {
		t.Fatalf("local timeout changed the node's availability: %+v, %q", summary, code)
	}
}

func TestCancellationAndStorageFailureStopDispatch(t *testing.T) {
	for _, failStore := range []bool{false, true} {
		t.Run(fmt.Sprintf("storage_failure_%t", failStore), func(t *testing.T) {
			store := &fakeStore{nodes: fixtureNodes(4)}
			if failStore {
				store.writeErr = errors.New("synthetic-private-store-failure")
			}
			settings := fixtureSettings()
			settings.Parallelism = 2
			started := make(chan string, 4)
			finishFirst := make(chan struct{})
			var active atomic.Int32
			m := newFixtureMonitor(t, settings, store, fakeEngine{
				run: func(ctx context.Context, node vless.Outbound, _ *url.URL, _ bool) probe.Result {
					active.Add(1)
					defer active.Add(-1)
					started <- node.Settings.Address
					if failStore && node.Settings.Address == "node0.example.invalid" {
						<-finishFirst
						return probe.Result{Attempted: true}
					}
					<-ctx.Done()
					return probe.Result{Attempted: true, Code: probe.Cancelled}
				},
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			summaries, done := make(chan Summary, 1), make(chan error, 1)
			go func() { done <- m.Run(ctx, false, func(s Summary) error { summaries <- s; return nil }) }()
			receive(t, started)
			receive(t, started)
			if failStore {
				close(finishFirst)
			} else {
				cancel()
			}
			err := receive(t, done)
			s := receive(t, summaries)
			if active.Load() != 0 || s.Checked != 2 || s.Skipped != 2 || len(started) != 0 {
				t.Fatalf("workers continued after termination: %+v", s)
			}
			if failStore {
				if err != ErrRecord || s.Status != "error" || s.Categories[string(ErrRecord)] != 1 || s.Stored != 0 {
					t.Fatalf("SQLite error did not stop the scheduler: %+v, %v", s, err)
				}
			} else if err != nil || s.Status != "cancelled" || s.Cancelled != 2 || s.Stored != 2 {
				t.Fatalf("cancellation did not finish and store in-flight observations: %+v, %v", s, err)
			}
		})
	}
}
