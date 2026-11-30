package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenCreatesPrivateDatabaseAndRollbackJournal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private state?#")
	store := openStore(t, dir)
	path := filepath.Join(dir, databaseName)
	assertMode := func(path string, want os.FileMode) {
		t.Helper()
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode(); mode != want {
			t.Fatalf("mode %v, want %v", mode, want)
		}
	}
	assertMode(dir, os.ModeDir|0o700)
	assertMode(path, 0o600)
	var version int
	if err := store.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema version = %d, %v", version, err)
	}
	var foreignKeys int
	if err := store.db.QueryRow(`PRAGMA foreign_keys`).Scan(&foreignKeys); err != nil || foreignKeys != 1 {
		t.Fatalf("foreign key setting = %d, %v", foreignKeys, err)
	}
	tx, err := store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO subscriptions VALUES ('fixture', 'https://example.invalid/private', 1)`); err != nil {
		t.Fatal(err)
	}
	assertMode(path+"-journal", 0o600)
}

func TestOpenRejectsUnknownVersion(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	store := openStore(t, dir)
	if _, err := store.db.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := Open(t.Context(), dir); err != ErrSchema {
		if other != nil {
			other.Close()
		}
		t.Fatalf("opening a newer schema returned %v", err)
	}
}
