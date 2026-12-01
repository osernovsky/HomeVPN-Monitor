package storage

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
	"github.com/osernovsky/HomeVPN-Monitor/internal/testxray"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

func TestIncompatibleCleanupIsSeparateAtomicAndPreservesLifetimeHistory(t *testing.T) {
	const rejected = linkPrefix + "rejected.example.invalid:443?security=none&type=ws"
	const historic = linkPrefix + "historic.example.invalid:443?security=none&type=ws"
	const secondTarget = "https://target.example.invalid/secondary"
	ctx := t.Context()
	dir, store, goodID := fixtureStore(t)
	endpoint, importer := testImporter(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, nodeA+"\n"+rejected+"\n"+historic+"\n"+nodeB)
	})
	refresh(t, store, subscriptionName, endpoint, importer, subscription.ChangeCounts{New: 3, Existing: 1})
	refresh(t, store, "other", endpoint, importer, subscription.ChangeCounts{New: 4})
	parserID, rejectedID, historicID, vanishedID := fixtureID(t, nodeUnsupported), fixtureID(t, rejected), fixtureID(t, historic), fixtureID(t, nodeB)
	if _, err := store.db.Exec(`INSERT INTO nodes VALUES (?, ?, 'legacy', ?, 'other', 'tls', 0, 1)`, subscriptionName, parserID, nodeUnsupported); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{rejectedID, vanishedID} {
		if _, err := store.db.Exec(`UPDATE nodes SET active = 0 WHERE subscription_name = ? AND config_id = ?`, subscriptionName, id); err != nil {
			t.Fatal(err)
		}
	}
	now := fixtureTime()
	unsupported := Check{CheckedAt: now, Outcome: Unsupported, ErrorCategory: CategoryXrayConfig}
	for _, id := range []string{parserID, rejectedID, historicID} {
		record(t, store, id, testTarget, unsupported)
	}
	record(t, store, historicID, secondTarget, failed(now.Add(-8*24*time.Hour)))
	record(t, store, goodID, testTarget, succeeded(now, 57*time.Millisecond))
	if purged, err := store.PruneChecks(ctx, now); err != nil || purged != 1 {
		t.Fatalf("expected the only retained evidence to be cumulative: %d, %v", purged, err)
	}
	reader, err := OpenReader(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	beforeInfo, err := reader.SubscriptionInfo(ctx, subscriptionName)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.loadSubscription(ctx, subscriptionName, false)
	if err != nil {
		t.Fatal(err)
	}
	good := statistics(t, store, goodID, testTarget, now)
	history := statistics(t, store, historicID, secondTarget, now)
	engine := testxray.Engine{Check: func(_ context.Context, out vless.Outbound) probe.Code {
		if out.StreamSettings["security"] == "none" {
			return probe.XrayConfig
		}
		return probe.OK
	}}
	checker := importer.WithCompatibility(engine.Resolve)
	want := CleanupReport{Inspected: 5, ParserRejected: 1, XrayRejected: 2, Deactivate: 2, PreserveHistory: 1, DeleteNodes: 2, DeleteSeries: 2, DeleteResults: 2}
	if preview, err := store.CleanupIncompatible(ctx, subscriptionName, checker, false); err != nil || preview != want {
		t.Fatalf("wrong cleanup preview: %+v, %v", preview, err)
	}
	if after, err := store.loadSubscription(ctx, subscriptionName, false); err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("the preview changed storage")
	}
	if _, err := store.db.Exec(`CREATE TRIGGER reject_cleanup BEFORE DELETE ON nodes WHEN old.config_id = '` + rejectedID + `' BEGIN SELECT RAISE(ABORT, 'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if got, err := store.CleanupIncompatible(ctx, subscriptionName, checker, true); err != ErrDatabase || got != (CleanupReport{}) {
		t.Fatalf("SQLite failure returned applied changes: %+v, %v", got, err)
	}
	if repeat, err := store.CleanupIncompatible(ctx, subscriptionName, checker, false); err != nil || repeat != want {
		t.Fatal("the failed delete changed nodes, measurements or their activity")
	}
	if _, err := store.db.Exec(`DROP TRIGGER reject_cleanup`); err != nil {
		t.Fatal(err)
	}
	want.Applied = true
	if got, err := store.CleanupIncompatible(ctx, subscriptionName, checker, true); err != nil || got != want {
		t.Fatalf("wrong committed cleanup: %+v, %v", got, err)
	}
	after, err := store.loadSubscription(ctx, subscriptionName, false)
	if err != nil || after.source != before.source || after.revision != before.revision+1 {
		t.Fatal("cleanup changed the source or lost the membership revision")
	}
	remaining := make(map[string]bool)
	for _, node := range after.snapshot.Nodes {
		remaining[node.ID] = node.Active
	}
	if !reflect.DeepEqual(remaining, map[string]bool{goodID: true, historicID: false, vanishedID: false}) {
		t.Fatal("cleanup deleted protected membership or left an incompatible node active")
	}
	if got := statistics(t, store, goodID, testTarget, now); !reflect.DeepEqual(got, good) {
		t.Fatal("cleanup altered the compatible node's statistics")
	}
	if got := statistics(t, store, historicID, secondTarget, now); !reflect.DeepEqual(got, history) || got.Failures != 1 {
		t.Fatal("cleanup erased a cumulative failure on a different target")
	}
	if info, err := reader.SubscriptionInfo(ctx, subscriptionName); err != nil || !reflect.DeepEqual(info, beforeInfo) {
		t.Fatal("cleanup overwrote the latest import report")
	}
	if others, err := store.ActiveNodes(ctx, "other"); err != nil || len(others) != 4 {
		t.Fatal("cleanup affected another subscription")
	}
	if repeat, err := store.CleanupIncompatible(ctx, subscriptionName, checker, true); err != nil || repeat.DeleteNodes != 0 || repeat.Deactivate != 0 || repeat.PreserveHistory != 1 {
		t.Fatal("repeating cleanup tried to remove protected data")
	}
	assertIntegrity(t, store)
}

func assertIntegrity(t *testing.T, store *Store) {
	t.Helper()
	var integrity string
	if err := store.db.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatal("SQLite integrity check failed")
	}
	rows, err := store.db.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() || rows.Err() != nil {
		t.Fatal("SQLite foreign key check failed")
	}
}

func TestImportUsesTechnicalCompatibilityAndKeepsUnavailableHistory(t *testing.T) {
	endpoint, importer := testImporter(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, nodeA+"\n"+nodeB) })
	dir := t.TempDir()
	store := openStore(t, dir+"/state")
	id := fixtureID(t, nodeA)
	now := fixtureTime()
	var rejected atomic.Bool
	engine := testxray.Engine{Check: func(_ context.Context, out vless.Outbound) probe.Code {
		if out.Settings.Address == "a.example.invalid" && rejected.Load() {
			return probe.XrayConfig
		}
		return probe.OK
	}}
	checker := importer.WithCompatibility(engine.Resolve)
	refresh(t, store, subscriptionName, endpoint, checker, subscription.ChangeCounts{New: 2})
	record(t, store, id, testTarget, failed(now))
	initial := statistics(t, store, id, testTarget, now)
	refresh(t, store, subscriptionName, "", checker, subscription.ChangeCounts{Existing: 2})
	activeNode(t, store, id, 2)
	rejected.Store(true)
	report, err := store.RefreshSubscription(t.Context(), subscriptionName, "", checker)
	if err != nil || !report.Committed || report.Accepted != 1 || report.XrayRejected != 1 || report.Changes != (subscription.ChangeCounts{Existing: 1, Excluded: 1}) {
		t.Fatalf("an Xray update was counted as ordinary disappearance: %+v, %v", report, err)
	}
	if active, err := store.NodeActive(t.Context(), subscriptionName, id); err != nil || active {
		t.Fatal("the excluded configuration can still be queued")
	}
	reader, err := OpenReader(t.Context(), dir+"/state")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err := reader.ActiveURI(t.Context(), subscriptionName, id); err != ErrNotFound {
		t.Fatal("excluded URI remains available for copying")
	}
	before, err := store.loadSubscription(t.Context(), subscriptionName, false)
	if err != nil {
		t.Fatal(err)
	}
	missing := importer.WithCompatibility(func(context.Context) (subscription.Compatibility, error) {
		return subscription.Compatibility{}, subscription.ErrXrayMissing
	})
	if got, err := store.RefreshSubscription(t.Context(), subscriptionName, endpoint+"/different", missing); err != subscription.ErrXrayMissing || got.Committed || got.Accepted != 0 {
		t.Fatal("an unhealthy engine yielded a committed report")
	}
	if after, err := store.loadSubscription(t.Context(), subscriptionName, false); err != nil || !reflect.DeepEqual(after, before) {
		t.Fatal("infrastructure failure changed the active set or its source")
	}
	rejected.Store(false)
	refresh(t, store, subscriptionName, "", checker, subscription.ChangeCounts{Existing: 1, Returned: 1})
	if got := statistics(t, store, id, testTarget, now); !reflect.DeepEqual(got, initial) || got.Successes != 0 || got.Failures != 1 {
		t.Fatal("the compatible node with 0 percent availability lost its history")
	}
}
