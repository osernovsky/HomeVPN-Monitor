package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

func legacyFixture(t *testing.T, dir, source string) *sql.DB {
	t.Helper()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, databaseName)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(schemaV1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO subscriptions VALUES (?, ?, 1)", subscriptionName, source); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO nodes VALUES (?, ?, 'First', ?, 'ws', 'tls', 1, 1)",
		subscriptionName, fixtureID(t, nodeA), nodeA); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestExplicitV1MigrationOnConsistentBackup(t *testing.T) {
	endpoint, importer := testImporter(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/failed" {
			http.Error(w, "synthetic-private-upstream", http.StatusBadGateway)
			return
		}
		fmt.Fprintln(w, nodeA)
	})
	dir, copyDir := filepath.Join(t.TempDir(), "legacy"), filepath.Join(t.TempDir(), "backup")
	legacy := legacyFixture(t, dir, endpoint+"/saved?key=synthetic-source")
	id := fixtureID(t, nodeA)
	writer := openStore(t, dir)
	now := fixtureTime()
	record(t, writer, id, testTarget, succeeded(now, 70*time.Millisecond))
	record(t, writer, id, "https://other.example.invalid/", succeeded(now, 125*time.Millisecond))
	before := statistics(t, writer, id, testTarget, now)
	reader := openReader(t, dir)
	info, err := reader.SubscriptionInfo(t.Context(), subscriptionName)
	if err != nil || !info.NeedsMigration || !info.HasSource || info.LastSuccessful != nil || info.LastOperation != nil {
		t.Fatal("a version 1 subscription has fabricated import metadata")
	}
	if _, err := writer.RefreshSubscription(t.Context(), subscriptionName, "", importer); !errors.Is(err, ErrMigration) {
		t.Fatal("an ordinary import upgraded an existing database or lost its modification guard")
	}
	if err := os.Mkdir(copyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec("VACUUM INTO ?", filepath.Join(copyDir, databaseName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(copyDir, databaseName), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(t.Context(), copyDir); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(t.Context(), copyDir); err != nil {
		t.Fatalf("repeating migration: %v", err)
	}
	migrated := openStore(t, copyDir)
	var integrity string
	if err := migrated.db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatal("the migrated backup is not integral")
	}
	var invalid int
	if err := migrated.db.QueryRow("SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&invalid); err != nil || invalid != 0 {
		t.Fatal("the migrated backup has invalid references")
	}
	if reader := openReader(t, copyDir); reader.version != schemaVersion {
		t.Fatal("the migration didn't advance its schema")
	} else if info, err := reader.SubscriptionInfo(t.Context(), subscriptionName); err != nil || info.LastSuccessful != nil || info.NeedsMigration {
		t.Fatal("the migration fabricated a historical timestamp")
	}
	refresh(t, migrated, subscriptionName, "", importer, subscription.ChangeCounts{Existing: 1})
	newReader := openReader(t, copyDir)
	ok, err := newReader.SubscriptionInfo(t.Context(), subscriptionName)
	if err != nil || ok.LastSuccessful == nil || ok.LastOperation == nil ||
		ok.LastOperation.Category != "" || ok.LastOperation.Counts.Existing != 1 {
		t.Fatal("the successful import omitted its transaction's date or result")
	}
	if _, err := migrated.RefreshSubscription(t.Context(), subscriptionName, endpoint+"/failed", importer); err != subscription.ErrHTTP {
		t.Fatal("the bad replacement unexpectedly succeeded")
	}
	failed, err := newReader.SubscriptionInfo(t.Context(), subscriptionName)
	if err != nil || failed.LastSuccessful == nil || *failed.LastSuccessful != *ok.LastSuccessful ||
		failed.LastOperation == nil || failed.LastOperation.Category != string(subscription.ErrHTTP) {
		t.Fatal("the failed import did not leave the successful timestamp intact")
	}
	refresh(t, migrated, subscriptionName, "", importer, subscription.ChangeCounts{Existing: 1})
	if got := statistics(t, migrated, id, testTarget, now); !reflect.DeepEqual(got, before) {
		t.Fatal("the migration or import changed existing observations")
	}
	if got := statistics(t, migrated, id, "https://other.example.invalid/", now); got.Total != 1 ||
		got.AverageLatency == nil || *got.AverageLatency != 125*time.Millisecond {
		t.Fatal("the migration changed the separate target's observations")
	}
	var originalVersion int
	if err := legacy.QueryRow("PRAGMA user_version").Scan(&originalVersion); err != nil || originalVersion != legacyVersion {
		t.Fatal("the original database was changed while testing the backup")
	}
}

func TestBadMigrationRollsBackItsSchema(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "legacy")
	db := legacyFixture(t, dir, "https://synthetic.example.invalid/")
	if _, err := db.Exec("CREATE TABLE subscription_imports (conflict TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(t.Context(), dir); err == nil {
		t.Fatal("the incompatible migration succeeded")
	}
	r := openReader(t, dir)
	if info, err := r.SubscriptionInfo(t.Context(), subscriptionName); err != nil || !info.NeedsMigration || !info.HasSource {
		t.Fatal("the failed transaction damaged the existing database")
	}
}
