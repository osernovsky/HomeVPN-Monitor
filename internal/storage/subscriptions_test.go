package storage

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
	"github.com/osernovsky/HomeVPN-Monitor/internal/testxray"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

const (
	subscriptionName = "fixture"
	testTarget       = "https://target.example.invalid/headers"
	linkPrefix       = "vless://11111111-1111-4111-8111-111111111111@"
	nodeA            = linkPrefix + "a.example.invalid:443?security=tls&type=ws#First"
	nodeB            = linkPrefix + "b.example.invalid:443?security=tls&type=grpc#Second"
	nodeUnsupported  = linkPrefix + "unsupported.example.invalid:443?security=tls&type=kcp#Unsupported"
)

func fixtureTime() time.Time { return time.Date(2026, 1, 25, 12, 30, 0, 0, time.UTC) }

func fixtureID(t *testing.T, uri string) string {
	t.Helper()
	description, err := vless.Describe(uri)
	if err != nil {
		t.Fatal(err)
	}
	return description.ID
}

func openStore(t *testing.T, dir string) *Store {
	t.Helper()
	store, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func testImporter(t *testing.T, handler http.HandlerFunc) (string, *subscription.Importer) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return server.URL, testxray.Importer(roots)
}

func fixtureStore(t *testing.T) (string, *Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private-state")
	store := openStore(t, dir)
	endpoint, importer := testImporter(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, nodeA) })
	refresh(t, store, subscriptionName, endpoint, importer, subscription.ChangeCounts{New: 1})
	return dir, store, fixtureID(t, nodeA)
}

func refresh(t *testing.T, store *Store, name, source string, importer *subscription.Importer, want subscription.ChangeCounts) {
	t.Helper()
	report, err := store.RefreshSubscription(t.Context(), name, source, importer)
	if err != nil || report.Changes != want {
		t.Fatalf("refresh counts = %+v, error = %v, want %+v", report.Changes, err, want)
	}
}

func activeNode(t *testing.T, store *Store, id string, wantCount int) subscription.Node {
	t.Helper()
	nodes, err := store.ActiveNodes(t.Context(), subscriptionName)
	if err != nil || len(nodes) != wantCount {
		t.Fatalf("active node count = %d, error = %v, want %d", len(nodes), err, wantCount)
	}
	for _, node := range nodes {
		if node.ID == id {
			return node
		}
	}
	t.Fatal("expected active node is missing")
	return subscription.Node{}
}

func TestSubscriptionIdentityAndHistorySurviveRefreshAndRestart(t *testing.T) {
	const renamed = linkPrefix + "A.example.invalid:443?type=ws&security=tls#Renamed"
	const changed = linkPrefix + "a.example.invalid:443?security=none&type=ws#Changed"
	endpoint, importer := testImporter(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/first":
			fmt.Fprintln(w, nodeA+"\n"+nodeB+"\n"+nodeUnsupported)
		case "/rename", "/return":
			fmt.Fprintln(w, renamed+"\n"+nodeB+"\n"+nodeUnsupported)
		case "/disappear":
			fmt.Fprintln(w, nodeB+"\n"+nodeUnsupported)
		case "/changed":
			fmt.Fprintln(w, changed+"\n"+nodeB+"\n"+nodeUnsupported)
		case "/partial":
			fmt.Fprintln(w, nodeA+"\nvless://broken")
		case "/empty":
		default:
			http.Error(w, "synthetic-private-import-error", http.StatusBadGateway)
		}
	})
	dir := filepath.Join(t.TempDir(), "private-state")
	store := openStore(t, dir)
	refresh(t, store, subscriptionName, endpoint+"/first?token=synthetic-source", importer, subscription.ChangeCounts{New: 2})
	refresh(t, store, "other-subscription", endpoint+"/first", importer, subscription.ChangeCounts{New: 2})
	id, otherID := fixtureID(t, nodeA), fixtureID(t, nodeB)
	var rejected int
	if err := store.db.QueryRow(`SELECT count(*) FROM nodes WHERE config_id = ?`, fixtureID(t, nodeUnsupported)).Scan(&rejected); err != nil || rejected != 0 {
		t.Fatal("an incompatible configuration was stored")
	}
	if node := activeNode(t, store, otherID, 2); !node.Supported || node.Transport != "grpc" || node.Security != "tls" {
		t.Fatal("known transport, security or parser support was not stored")
	}
	now := fixtureTime()
	record(t, store, id, testTarget, succeeded(now, 70*time.Millisecond))
	record(t, store, otherID, testTarget, Check{CheckedAt: now, Outcome: Unsupported, ErrorCategory: CategoryXrayConfig})
	if stats := statistics(t, store, otherID, testTarget, now); stats.Last == nil || stats.Last.Outcome != Unsupported || stats.Failure7D != nil {
		t.Fatal("Xray incompatibility was not preserved as an excluded outcome")
	}
	initial := statistics(t, store, id, testTarget, now)
	if other, err := store.Statistics(t.Context(), "other-subscription", id, testTarget, now); err != nil || other.Total != 0 || other.Last != nil {
		t.Fatal("equal VLESS IDs in separate subscriptions shared statistics")
	}
	refresh(t, store, subscriptionName, endpoint+"/rename", importer, subscription.ChangeCounts{Existing: 2})
	node := activeNode(t, store, id, 2)
	if node.Name != "Renamed" || node.URI != renamed || node.ID != fixtureID(t, renamed) {
		t.Fatal("renaming and reordering did not update the same node")
	}
	refresh(t, store, subscriptionName, endpoint+"/disappear", importer, subscription.ChangeCounts{Existing: 1, Disappeared: 1})
	activeNode(t, store, otherID, 1)
	before, err := store.loadSubscription(t.Context(), subscriptionName, false)
	if err != nil || len(before.snapshot.Nodes) != 2 || before.source != endpoint+"/disappear" {
		t.Fatal("disappearance did not retain the complete private snapshot")
	}
	for _, failure := range []struct {
		path string
		want error
	}{{"/partial", subscription.ErrInvalid}, {"/error", subscription.ErrHTTP}, {"/empty", subscription.ErrEmpty}} {
		if report, err := store.RefreshSubscription(t.Context(), subscriptionName, endpoint+failure.path, importer); !errors.Is(err, failure.want) || report.Changes != (subscription.ChangeCounts{}) {
			t.Fatalf("failed import %s returned changes or the wrong error: %v, %+v", failure.path, err, report.Changes)
		}
	}
	if after, err := store.loadSubscription(t.Context(), subscriptionName, false); err != nil || !reflect.DeepEqual(after, before) {
		t.Fatal("a failed import replaced membership or the saved URL")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openStore(t, dir)
	refresh(t, store, subscriptionName, "", importer, subscription.ChangeCounts{Existing: 1})
	activeNode(t, store, otherID, 1)
	if got := statistics(t, store, id, testTarget, now); !reflect.DeepEqual(got, initial) {
		t.Fatal("the hidden node lost its history after restart")
	}
	refresh(t, store, subscriptionName, endpoint+"/return", importer, subscription.ChangeCounts{Existing: 1, Returned: 1})
	activeNode(t, store, id, 2)
	if got := statistics(t, store, id, testTarget, now); !reflect.DeepEqual(got, initial) {
		t.Fatal("the returned node did not regain its history")
	}
	refresh(t, store, subscriptionName, endpoint+"/changed", importer, subscription.ChangeCounts{New: 1, Existing: 1, Disappeared: 1})
	newID := fixtureID(t, changed)
	if newID == id || activeNode(t, store, newID, 2).Security != "none" || statistics(t, store, newID, testTarget, now).Total != 0 {
		t.Fatal("an essential security change reused a previous identity or its history")
	}
	if got := statistics(t, store, id, testTarget, now); !reflect.DeepEqual(got, initial) {
		t.Fatal("new settings altered the former configuration's history")
	}
	later := now.Add(retention + time.Nanosecond)
	if purged, err := store.PruneChecks(t.Context(), later); err != nil || purged != 2 {
		t.Fatalf("prune returned %d, %v, want 2 and nil", purged, err)
	}
	initial.Failure1H, initial.Failure24H, initial.Failure7D = nil, nil, nil
	initial.Valid1H, initial.Valid24H, initial.Valid7D = 0, 0, 0
	initial.AverageLatency1HNS, initial.Successful1H = nil, 0
	if got := statistics(t, store, id, testTarget, later); !reflect.DeepEqual(got, initial) {
		t.Fatal("pruning erased the inactive node or its lifetime statistics")
	}
}

func TestSubscriptionRollbackAfterSQLiteWriteFailure(t *testing.T) {
	_, store, id := fixtureStore(t)
	endpoint, importer := testImporter(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, linkPrefix+"blocked.example.invalid:443?security=tls#Blocked")
	})
	before, err := store.loadSubscription(t.Context(), subscriptionName, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`CREATE TEMP TRIGGER fail_import BEFORE INSERT ON nodes
		WHEN NEW.display_name = 'Blocked' BEGIN SELECT RAISE(ABORT, 'synthetic-private-db-error'); END`); err != nil {
		t.Fatal(err)
	}
	if report, err := store.RefreshSubscription(t.Context(), subscriptionName, endpoint, importer); err != ErrDatabase || report.Changes != (subscription.ChangeCounts{}) {
		t.Fatal("write failure was not reported with a safe category and no committed changes")
	}
	if after, err := store.loadSubscription(t.Context(), subscriptionName, false); err != nil || !reflect.DeepEqual(after, before) {
		t.Fatal("a failing node write committed the URL, revision or disappearance")
	}
	activeNode(t, store, id, 1)
	if _, err := store.db.Exec(`DROP TRIGGER fail_import`); err != nil {
		t.Fatal(err)
	}
	refresh(t, store, subscriptionName, endpoint, importer, subscription.ChangeCounts{New: 1, Disappeared: 1})
}

func TestSlowRefreshCannotReplaceNewerCommit(t *testing.T) {
	dir, first, _ := fixtureStore(t)
	second := openStore(t, dir)
	started, release := make(chan struct{}), make(chan struct{}, 1)
	endpoint, importer := testImporter(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			fmt.Fprintln(w, nodeA)
			return
		}
		fmt.Fprintln(w, nodeB)
	})
	t.Cleanup(func() { close(release) })
	done := make(chan error, 1)
	go func() {
		_, err := first.RefreshSubscription(t.Context(), subscriptionName, endpoint+"/slow", importer)
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("slow request ended early: %v", err)
	}
	refresh(t, second, subscriptionName, endpoint+"/fast", importer, subscription.ChangeCounts{New: 1, Disappeared: 1})
	release <- struct{}{}
	if err := <-done; err != ErrStale {
		t.Fatalf("stale import returned %v", err)
	}
	activeNode(t, first, fixtureID(t, nodeB), 1)
}

func TestOpenRefusesInsecurePaths(t *testing.T) {
	for _, test := range []struct {
		name  string
		setup func(string) error
	}{
		{"shared directory", func(dir string) error { return os.Chmod(dir, 0o755) }},
		{"shared database", func(dir string) error { return os.WriteFile(filepath.Join(dir, databaseName), nil, 0o644) }},
		{"shared sidecar", func(dir string) error { return os.WriteFile(filepath.Join(dir, databaseName+"-wal"), nil, 0o644) }},
		{"symlink database", func(dir string) error { return os.Symlink("nowhere", filepath.Join(dir, databaseName)) }},
		{"symlink journal", func(dir string) error { return os.Symlink("nowhere", filepath.Join(dir, databaseName+"-journal")) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private-state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := test.setup(dir); err != nil {
				t.Fatal(err)
			}
			// Ensure shared-file fixtures are independent of the runner's umask.
			for _, suffix := range []string{"", "-wal"} {
				path := filepath.Join(dir, databaseName+suffix)
				if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
					if err := os.Chmod(path, 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			if store, err := Open(t.Context(), dir); err != ErrPermissions {
				if store != nil {
					store.Close()
				}
				t.Fatalf("insecure storage returned %v", err)
			}
		})
	}
}
