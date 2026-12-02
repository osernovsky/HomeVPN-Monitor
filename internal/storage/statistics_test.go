package storage

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func BenchmarkActiveStatistics(b *testing.B) {
	const nodes = 64
	const checks = 7 * 24 * 12
	const latency = 500 * time.Millisecond
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	dir := filepath.Join(b.TempDir(), "state")
	store, err := Open(b.Context(), dir)
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	tx, err := store.db.BeginTx(b.Context(), nil)
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO subscriptions (name, source_url, revision) VALUES ('fixture', 'https://fixture.invalid/', 1)`); err != nil {
		b.Fatal(err)
	}
	for i := 1; i <= nodes; i++ {
		id := fmt.Sprintf("fixture-%03d", i)
		if _, err := tx.Exec(`INSERT INTO nodes VALUES ('fixture', ?, ?, '', 'raw', 'reality', 1, 1)`, id, id); err != nil {
			b.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO check_series VALUES (?, 'fixture', ?, ?, ?, ?, 0, ?, ?, 'success', ?, '')`,
			i, id, testTarget, checks, checks, int64(latency)*checks, now.UnixNano(), int64(latency)); err != nil {
			b.Fatal(err)
		}
		// Seven days of indexed five-minute measurements per node.
		if _, err := tx.Exec(`
			WITH RECURSIVE ticks(i) AS (VALUES (0) UNION ALL SELECT i+1 FROM ticks WHERE i+1 < ?)
			INSERT INTO measurements (series_id, checked_at_ns, outcome, latency_ns, error_category)
			SELECT ?, ? - i * ?, 'success', ?, '' FROM ticks
		`, checks, i, now.UnixNano(), int64(5*time.Minute), int64(latency)); err != nil {
			b.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	reader, err := OpenReader(b.Context(), dir)
	if err != nil {
		b.Fatal(err)
	}
	defer reader.Close()
	for b.Loop() {
		stats, err := reader.ActiveStatistics(b.Context(), "fixture", testTarget, now)
		if err != nil || len(stats) != nodes || stats[0].Statistics.Successful1H != 13 {
			b.Fatalf("unexpected aggregate result: %d nodes, %v", len(stats), err)
		}
	}
	b.ReportMetric(nodes*checks, "measurements")
}
