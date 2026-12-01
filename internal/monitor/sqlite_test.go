package monitor

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/status"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
	"github.com/osernovsky/HomeVPN-Monitor/internal/testxray"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

// Use two SQLite handles as the CLI importer and watcher do. Updating the
// subscription while one worker is occupied must never probe the old queue.
func TestManualImportDuringCycleAndHistoryAfterRestart(t *testing.T) {
	settings := fixtureSettings()
	settings.Parallelism = 1
	dir := filepath.Join(t.TempDir(), "state")
	open := func() *storage.Store {
		t.Helper()
		db, err := storage.Open(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	watch, importerStore := open(), open()
	links := fixtureNodes(3)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/initial":
			fmt.Fprintln(w, links[0].URI+"#Original", "\n"+links[1].URI)
		case "/updated":
			fmt.Fprintln(w, links[2].URI)
		case "/returned":
			fmt.Fprintln(w, links[0].URI+"#Renamed", "\n"+links[1].URI, "\n"+links[2].URI)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	importer := testxray.Importer(roots)
	refresh := func(path string, want subscription.ChangeCounts) {
		t.Helper()
		report, err := importerStore.RefreshSubscription(t.Context(), settings.Subscription, server.URL+path, importer)
		if err != nil || report.Changes != want {
			t.Fatalf("refresh error %v, changes %+v, want %+v", err, report.Changes, want)
		}
	}
	refresh("/initial", subscription.ChangeCounts{New: 2})
	nodes, err := watch.ActiveNodes(t.Context(), settings.Subscription)
	if err != nil || len(nodes) != 2 {
		t.Fatal("fixture did not persist two initial nodes")
	}
	known := time.Now().Add(-8 * 24 * time.Hour)
	latency := 2 * time.Millisecond
	if err := watch.RecordCheck(t.Context(), settings.Subscription, nodes[0].ID, settings.VPNURL, storage.Check{
		CheckedAt: known, Outcome: storage.Success, Latency: &latency,
	}); err != nil {
		t.Fatal(err)
	}
	snapshot := func(now time.Time) status.Snapshot {
		t.Helper()
		reader, err := storage.OpenReader(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		result, err := status.Capture(t.Context(), reader, status.Settings{
			Subscription: settings.Subscription, Target: settings.VPNURL, Interval: settings.Interval,
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := newFixtureMonitor(t, settings, watch, fakeEngine{run: func(context.Context, vless.Outbound, *url.URL, bool) probe.Result {
		return probe.Result{Attempted: true, Latency: 6 * time.Millisecond}
	}})
	if err := first.Run(t.Context(), true, func(s Summary) error {
		if s.Success != 2 || s.Stored != 2 || s.Pruned != 1 {
			t.Fatalf("wrong observations from the first cycle: %+v", s)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	beforeRestart := snapshot(now)
	if beforeRestart.Summary.Success != 2 || beforeRestart.Summary.ValidLifetime != 3 ||
		beforeRestart.Nodes[0].Windows.Week.Valid != 1 || beforeRestart.Nodes[0].LifetimeSuccesses != 2 {
		t.Fatal("the first snapshot did not retain the pruned success in lifetime statistics")
	}
	if err := watch.Close(); err != nil {
		t.Fatal(err)
	}
	watch = open()
	if resumed := snapshot(now); resumed.Summary != beforeRestart.Summary || resumed.Nodes[0].LifetimeSuccesses != 2 {
		t.Fatal("reopening the monitor and reader changed the snapshot")
	}
	started := make(chan struct{}, 2)
	finish := make(chan struct{})
	m := newFixtureMonitor(t, settings, watch, fakeEngine{run: func(ctx context.Context, _ vless.Outbound, _ *url.URL, _ bool) probe.Result {
		started <- struct{}{}
		select {
		case <-finish:
			return probe.Result{Attempted: true, Latency: 6 * time.Millisecond}
		case <-ctx.Done():
			return probe.Result{Code: probe.Cancelled}
		}
	}})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	summaries, done := make(chan Summary, 1), make(chan error, 1)
	go func() { done <- m.Run(ctx, true, func(summary Summary) error { summaries <- summary; return nil }) }()
	receive(t, started)
	refresh("/updated", subscription.ChangeCounts{New: 1, Disappeared: 2})
	if current := snapshot(time.Now()); len(current.Nodes) != 1 || current.Summary.Unknown != 1 || current.Summary.ValidLifetime != 0 {
		t.Fatal("a snapshot during the cycle showed nodes removed by the import")
	}
	close(finish)
	if err := receive(t, done); err != nil {
		t.Fatal(err)
	}
	if s := receive(t, summaries); s.Active != 2 || s.Checked != 1 || s.Success != 1 || s.Stored != 1 || s.Skipped != 1 || s.Pruned != 0 || len(started) != 0 {
		t.Fatalf("wrong snapshot handling: %+v", s)
	}
	if err := watch.Close(); err != nil {
		t.Fatal(err)
	}
	watch = open()
	stats := func(id string) storage.Statistics {
		t.Helper()
		result, err := watch.Statistics(t.Context(), settings.Subscription, id, settings.VPNURL, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if got := stats(nodes[0].ID); got.Successes != 3 || got.SuccessfulLatencySum != 14*time.Millisecond {
		t.Fatal("pruning or the restart lost the inactive node's history")
	}
	if got := stats(nodes[1].ID); got.Total != 1 {
		t.Fatal("the absent queued node got an extra observation")
	}
	refresh("/returned", subscription.ChangeCounts{Existing: 1, Returned: 2})
	restored := snapshot(time.Now())
	if restored.Summary.Active != 3 || restored.Summary.Success != 2 || restored.Summary.Unknown != 1 || restored.Summary.ValidLifetime != 4 {
		t.Fatal("the returned configurations did not reappear with their prior measurements")
	}
	renamed, err := vless.Describe(links[0].URI)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range restored.Nodes {
		if node.ID == renamed.ID && (node.Name != "Renamed" || node.LifetimeSuccesses == 0) {
			t.Fatal("the snapshot lost the latest name or history of the renamed node")
		}
	}
	m = newFixtureMonitor(t, settings, watch, fakeEngine{run: func(context.Context, vless.Outbound, *url.URL, bool) probe.Result {
		return probe.Result{Attempted: true, Latency: 4 * time.Millisecond}
	}})
	if summary, code := m.cycle(t.Context()); code != "" || summary.Active != 3 || summary.Success != 3 || summary.Stored != 3 {
		t.Fatalf("updated set was not loaded on the next cycle: %+v, %q", summary, code)
	}
	if got := stats(nodes[0].ID); got.Successes != 4 || got.AverageLatency == nil || *got.AverageLatency != 4500*time.Microsecond {
		t.Fatal("the returned node did not continue its cumulative statistics")
	}
	if got := stats(nodes[1].ID); got.Successes != 2 {
		t.Fatal("the returned queued node did not enter the following cycle")
	}
	active, err := watch.ActiveNodes(t.Context(), settings.Subscription)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range active {
		if strings.HasPrefix(node.URI, links[0].URI) && node.Name != "Renamed" {
			t.Fatal("the restored node did not keep its updated name")
		}
	}
	if got := snapshot(time.Now()); got.Summary.Success != 3 || got.Summary.ValidLifetime != 7 {
		t.Fatal("the snapshot did not include the continued accumulation")
	}
}
