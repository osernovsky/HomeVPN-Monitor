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
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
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
	importer := subscription.NewImporterWithRoots(roots)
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
	close(finish)
	if err := receive(t, done); err != nil {
		t.Fatal(err)
	}
	if s := receive(t, summaries); s.Active != 2 || s.Checked != 1 || s.Success != 1 || s.Stored != 1 || s.Skipped != 1 || s.Pruned != 1 || len(started) != 0 {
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
	if got := stats(nodes[0].ID); got.Successes != 2 || got.SuccessfulLatencySum != 8*time.Millisecond || got.AverageLatency == nil || *got.AverageLatency != 4*time.Millisecond {
		t.Fatal("pruning or the restart lost the inactive node's history")
	}
	if got := stats(nodes[1].ID); got.Total != 0 || got.Last != nil || got.Failure7D != nil {
		t.Fatal("the absent queued node got an observation")
	}
	refresh("/returned", subscription.ChangeCounts{Existing: 1, Returned: 2})
	m = newFixtureMonitor(t, settings, watch, fakeEngine{run: func(context.Context, vless.Outbound, *url.URL, bool) probe.Result {
		return probe.Result{Attempted: true, Latency: 4 * time.Millisecond}
	}})
	if summary, code := m.cycle(t.Context()); code != "" || summary.Active != 3 || summary.Success != 3 || summary.Stored != 3 {
		t.Fatalf("updated set was not loaded on the next cycle: %+v, %q", summary, code)
	}
	if got := stats(nodes[0].ID); got.Successes != 3 || got.AverageLatency == nil || *got.AverageLatency != 4*time.Millisecond {
		t.Fatal("the returned node did not continue its cumulative statistics")
	}
	if got := stats(nodes[1].ID); got.Successes != 1 {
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
}
