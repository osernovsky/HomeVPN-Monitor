package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func openReader(t *testing.T, dir string) *Reader {
	t.Helper()
	reader, err := OpenReader(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	return reader
}

func TestReaderLeavesMissingAndIncompatibleFilesUntouched(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "private fixture")
	if reader, err := OpenReader(t.Context(), dir); reader != nil || err != ErrDatabaseMissing {
		t.Fatalf("missing directory returned %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("a read created the state directory")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if reader, err := OpenReader(t.Context(), dir); reader != nil || err != ErrDatabaseMissing {
		t.Fatalf("missing database returned %v", err)
	}
	dbFile := filepath.Join(dir, databaseName)
	if _, err := os.Stat(dbFile); !os.IsNotExist(err) {
		t.Fatal("a read created the database")
	}
	for _, data := range [][]byte{nil, bytes.Repeat([]byte("synthetic incompatible file"), 8)} {
		if err := os.WriteFile(dbFile, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if reader, err := OpenReader(t.Context(), dir); reader != nil || err != ErrSchema {
			t.Fatalf("incompatible database returned %v", err)
		}
		if got, err := os.ReadFile(dbFile); err != nil || !bytes.Equal(got, data) {
			t.Fatal("a read modified an incompatible database")
		}
	}
	if err := os.Chmod(dbFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if reader, err := OpenReader(t.Context(), dir); reader != nil || err != ErrPermissions {
		t.Fatalf("unprotected database returned %v", err)
	}
}

func TestActiveStatisticsSharesStatisticsAndReadsCommittedSnapshot(t *testing.T) {
	dir, writer, id := fixtureStore(t)
	reader := openReader(t, dir)
	now := fixtureTime()
	record(t, writer, id, testTarget, succeeded(now, 2*time.Millisecond))
	read := func() NodeStatistics {
		t.Helper()
		nodes, err := reader.ActiveStatistics(t.Context(), subscriptionName, testTarget, now)
		if err != nil || len(nodes) != 1 || nodes[0].ID != id {
			t.Fatalf("read active statistics returned %d rows, %v", len(nodes), err)
		}
		return nodes[0]
	}
	before := read()
	if want := statistics(t, writer, id, testTarget, now); !reflect.DeepEqual(before.Statistics, want) {
		t.Fatal("bulk statistics diverged from the single-node Store API")
	}
	if _, err := reader.db.Exec(`UPDATE nodes SET display_name='a reader must not write'`); err == nil {
		t.Fatal("the read-only connection accepted an update")
	}
	tx, err := writer.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE nodes SET display_name='Renamed fixture'; UPDATE check_series SET last_latency_ns=3000000, successful_latency_ns=3000000`); err != nil {
		t.Fatal(err)
	}
	if got := read(); !reflect.DeepEqual(got, before) {
		t.Fatal("the reader saw uncommitted metadata or statistics")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.Name != "Renamed fixture" || got.Statistics.Last.Latency == nil || *got.Statistics.Last.Latency != 3*time.Millisecond {
		t.Fatal("metadata and statistics did not reflect the same committed state")
	}
	if _, err := writer.db.Exec(`UPDATE check_series SET last_error_category='synthetic-private-text'`); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ActiveStatistics(t.Context(), subscriptionName, testTarget, now); err != ErrSchema {
		t.Fatalf("unexpected diagnostic for an invalid stored error category: %v", err)
	}
	if _, err := writer.db.Exec(`UPDATE nodes SET active=0`); err != nil {
		t.Fatal(err)
	}
	if nodes, err := reader.ActiveStatistics(t.Context(), subscriptionName, testTarget, now); err != nil || len(nodes) != 0 || nodes == nil {
		t.Fatalf("empty known subscription returned %d rows, %v", len(nodes), err)
	}
	if _, err := reader.ActiveStatistics(t.Context(), "unknown-fixture", testTarget, now); err != ErrNotFound {
		t.Fatalf("unknown subscription returned %v", err)
	}
}

func TestReaderReportsExclusiveLock(t *testing.T) {
	dir, writer, _ := fixtureStore(t)
	reader := openReader(t, dir)
	reserved, err := writer.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer reserved.Close()
	if _, err := reserved.ExecContext(t.Context(), `BEGIN EXCLUSIVE`); err != nil {
		t.Fatal(err)
	}
	defer reserved.ExecContext(t.Context(), `ROLLBACK`)
	if _, err := reader.ActiveStatistics(t.Context(), subscriptionName, testTarget, fixtureTime()); err != ErrBusy {
		t.Fatalf("an exclusive SQLite lock returned %v", err)
	}
}
