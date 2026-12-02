package storage

import (
	"math"
	"reflect"
	"sync"
	"testing"
	"time"
)

func succeeded(when time.Time, latency time.Duration) Check {
	return Check{CheckedAt: when, Outcome: Success, Latency: &latency}
}

func failed(when time.Time) Check {
	return Check{CheckedAt: when, Outcome: Failure, ErrorCategory: CategoryTimeout}
}

func record(t *testing.T, store *Store, id, target string, check Check) {
	t.Helper()
	if err := store.RecordCheck(t.Context(), subscriptionName, id, target, check); err != nil {
		t.Fatalf("record %s: %v", check.Outcome, err)
	}
}

func statistics(t *testing.T, store *Store, id, target string, now time.Time) Statistics {
	t.Helper()
	stats, err := store.Statistics(t.Context(), subscriptionName, id, target, now)
	if err != nil {
		t.Fatal(err)
	}
	return stats
}

func checkPercentage(t *testing.T, got *float64, want float64) {
	t.Helper()
	if got == nil || math.Abs(*got-want) > 1e-10 {
		t.Fatalf("expected a failure percentage of %.10f", want)
	}
}

func TestStatisticsWindowsRetentionAndRestart(t *testing.T) {
	dir, store, id := fixtureStore(t)
	now := fixtureTime().In(time.FixedZone("fixture-zone", 3*60*60))
	if got := statistics(t, store, id, testTarget, now); !reflect.DeepEqual(got, Statistics{}) {
		t.Fatal("empty statistics must use nil for the last check, average and percentages")
	}
	// Write the latest reading first. Subsequent backdated writes update the
	// counters without replacing its timestamp, failure status or nil latency.
	for _, check := range []Check{
		failed(now),
		succeeded(now.Add(-8*24*time.Hour), 800*time.Millisecond),
		failed(now.Add(-retention - time.Nanosecond)),
		failed(now.Add(-retention)),
		failed(now.Add(-24*time.Hour - time.Nanosecond)),
		succeeded(now.Add(-24*time.Hour), 80*time.Millisecond),
		succeeded(now.Add(-time.Hour-time.Nanosecond), 20*time.Millisecond),
		failed(now.Add(-time.Hour)),
		succeeded(now.Add(-15*time.Minute), 40*time.Millisecond),
		{CheckedAt: now.Add(-10 * time.Minute), Outcome: Unsupported, ErrorCategory: CategoryUnsupported},
		{CheckedAt: now.Add(-8 * time.Minute), Outcome: Skipped, ErrorCategory: CategoryControl},
		{CheckedAt: now.Add(-6 * time.Minute), Outcome: Infrastructure, ErrorCategory: CategoryXrayStart},
		{CheckedAt: now.Add(-4 * time.Minute), Outcome: Cancelled, ErrorCategory: CategoryCancelled},
	} {
		record(t, store, id, testTarget, check)
	}
	before := statistics(t, store, id, testTarget, now)
	if before.Total != 13 || before.Successes != 4 || before.Failures != 5 || before.SuccessfulLatencySum != 940*time.Millisecond ||
		before.AverageLatency == nil || *before.AverageLatency != 235*time.Millisecond {
		t.Fatal("invalid lifetime counters or average")
	}
	if before.Last == nil || before.Last.CheckedAt != now.UTC() || before.Last.Outcome != Failure || before.Last.ErrorCategory != CategoryTimeout || before.Last.Latency != nil {
		t.Fatal("the latest failed check must retain its UTC time and error category with no latency")
	}
	checkPercentage(t, before.Failure1H, 200.0/3)
	checkPercentage(t, before.Failure24H, 40)
	checkPercentage(t, before.Failure7D, 400.0/7)
	if before.Valid1H != 3 || before.Valid24H != 5 || before.Valid7D != 7 {
		t.Fatal("invalid window denominators at the inclusive boundaries")
	}
	var excluded int
	if err := store.db.QueryRow(`SELECT COUNT(DISTINCT outcome) FROM measurements WHERE outcome NOT IN ('success', 'failure')`).Scan(&excluded); err != nil || excluded != 4 {
		t.Fatal("the non-counting outcomes must remain available as distinct measurements")
	}
	if purged, err := store.PruneChecks(t.Context(), now); err != nil || purged != 2 {
		t.Fatalf("prune returned %d, %v, want 2 and nil", purged, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openStore(t, dir)
	if after := statistics(t, store, id, testTarget, now); !reflect.DeepEqual(after, before) {
		t.Fatal("pruning and reopening changed lifetime statistics or active windows")
	}
	later := now.Add(8 * 24 * time.Hour)
	if purged, err := store.PruneChecks(t.Context(), later); err != nil || purged != 11 {
		t.Fatalf("prune returned %d, %v, want 11 and nil", purged, err)
	}
	before.Failure1H, before.Failure24H, before.Failure7D = nil, nil, nil
	before.Valid1H, before.Valid24H, before.Valid7D = 0, 0, 0
	before.AverageLatency1HNS, before.Successful1H = nil, 0
	if after := statistics(t, store, id, testTarget, later); !reflect.DeepEqual(after, before) {
		t.Fatal("pruning all details should leave lifetime totals, average and last check intact")
	}
	record(t, store, id, testTarget, succeeded(later, 60*time.Millisecond))
	stats := statistics(t, store, id, testTarget, later)
	if stats.Total != 14 || stats.Last == nil || stats.Last.Latency == nil || *stats.Last.Latency != 60*time.Millisecond ||
		stats.AverageLatency == nil || *stats.AverageLatency != 200*time.Millisecond {
		t.Fatal("lifetime totals were not continued after clearing individual measurements")
	}
	checkPercentage(t, stats.Failure7D, 0)
}

func TestStatisticsKeepHTTPSGoalsSeparate(t *testing.T) {
	_, store, id := fixtureStore(t)
	now := fixtureTime()
	const target = "https://TARGET.EXAMPLE.INVALID:443?q=b&q=a"
	const equivalent = "https://target.example.invalid/?q=b&q=a"
	const distinct = "https://target.example.invalid/?q=a&q=b"
	record(t, store, id, target, succeeded(now, 0))
	record(t, store, id, distinct, failed(now))
	record(t, store, id, equivalent, failed(now.Add(time.Nanosecond)))
	first := statistics(t, store, id, equivalent, now)
	if first.Total != 2 || first.Successes != 1 || first.AverageLatency == nil || *first.AverageLatency != 0 {
		t.Fatal("equivalent targets should share lifetime statistics including valid zero latency")
	}
	checkPercentage(t, first.Failure1H, 0) // The second check is after the window end.
	if first.Valid1H != 1 {
		t.Fatal("a later observation entered an earlier snapshot window")
	}
	checkPercentage(t, statistics(t, store, id, distinct, now).Failure1H, 100)
	if stats := statistics(t, store, id, "https://target.example.invalid:8443/?q=b&q=a", now); stats.Total != 0 {
		t.Fatal("a different port reused the previous target's statistics")
	}
}

func TestHourlyLatencyMatchesStoreAndReader(t *testing.T) {
	dir, store, id := fixtureStore(t)
	now := fixtureTime()
	for _, check := range []Check{
		succeeded(now.Add(-time.Hour-time.Nanosecond), 9*time.Nanosecond),
		succeeded(now.Add(-time.Hour), 0),
		succeeded(now, time.Nanosecond),
		succeeded(now.Add(time.Nanosecond), 7*time.Nanosecond),
		failed(now),
		{CheckedAt: now, Outcome: Infrastructure, ErrorCategory: CategoryXrayStart},
		{CheckedAt: now, Outcome: Cancelled, ErrorCategory: CategoryCancelled},
		{CheckedAt: now, Outcome: Skipped, ErrorCategory: CategoryControl},
		{CheckedAt: now, Outcome: Unsupported, ErrorCategory: CategoryUnsupported},
	} {
		record(t, store, id, testTarget, check)
	}
	const alternateTarget = "https://target.example.invalid/alternate"
	record(t, store, id, alternateTarget, failed(now))
	if _, err := store.db.Exec(`
		INSERT INTO subscriptions (name, source_url, revision) VALUES ('other', 'https://other.invalid/', 1);
		INSERT INTO nodes (subscription_name, config_id, display_name, uri, transport, security, parser_supported, active)
		SELECT 'other', config_id, display_name, uri, transport, security, parser_supported, active
		FROM nodes WHERE subscription_name = ?
	`, subscriptionName); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordCheck(t.Context(), "other", id, testTarget, succeeded(now, 10*time.Second)); err != nil {
		t.Fatal(err)
	}

	got := statistics(t, store, id, testTarget, now)
	if got.Successful1H != 2 || got.AverageLatency1HNS == nil || *got.AverageLatency1HNS != 0.5 {
		t.Fatalf("hour window lost the inclusive boundaries or accepted foreign or invalid observations: %+v", got)
	}
	if got.Successes != 4 || got.SuccessfulLatencySum != 17*time.Nanosecond || *got.AverageLatency != 4*time.Nanosecond {
		t.Fatal("hourly aggregation changed lifetime statistics")
	}
	if alternate := statistics(t, store, id, alternateTarget, now); alternate.Successful1H != 0 || alternate.AverageLatency1HNS != nil {
		t.Fatal("a failure produced an hourly latency")
	}
	const zeroTarget = "https://target.example.invalid/zero"
	record(t, store, id, zeroTarget, succeeded(now, 0))
	zero := statistics(t, store, id, zeroTarget, now)
	if zero.Successful1H != 1 || zero.AverageLatency1HNS == nil || *zero.AverageLatency1HNS != 0 {
		t.Fatal("a measured zero latency was lost")
	}
	reader, err := OpenReader(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	for range 2 {
		nodes, err := reader.ActiveStatistics(t.Context(), subscriptionName, testTarget, now)
		if err != nil || len(nodes) != 1 || !reflect.DeepEqual(nodes[0].Statistics, got) {
			t.Fatalf("the batched reader disagrees with the single-node store: %+v, %v", nodes, err)
		}
	}
}

func TestRecordCheckRollsBackOnMeasurementFailure(t *testing.T) {
	_, store, id := fixtureStore(t)
	now := fixtureTime()
	record(t, store, id, testTarget, succeeded(now, 100*time.Millisecond))
	before := statistics(t, store, id, testTarget, now)
	if _, err := store.db.Exec(`CREATE TEMP TRIGGER fail_measurement BEFORE INSERT ON measurements
		BEGIN SELECT RAISE(ABORT, 'synthetic-private-db-error'); END`); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordCheck(t.Context(), subscriptionName, id, testTarget, failed(now)); err != ErrDatabase {
		t.Fatalf("failed measurement returned %v", err)
	}
	if after := statistics(t, store, id, testTarget, now); !reflect.DeepEqual(after, before) {
		t.Fatal("a rejected measurement modified the lifetime counters, latest check or failure window")
	}
	if _, err := store.db.Exec(`DROP TRIGGER fail_measurement`); err != nil {
		t.Fatal(err)
	}
	record(t, store, id, testTarget, failed(now))
	if stats := statistics(t, store, id, testTarget, now); stats.Total != 2 || stats.Last.Outcome != Failure || stats.Last.Latency != nil {
		t.Fatal("a successful retry must replace the last observation on a timestamp tie")
	}
}

func TestCheckInputRejectsFreeTextAndInvalidResults(t *testing.T) {
	_, store, id := fixtureStore(t)
	now := fixtureTime()
	zero := time.Duration(0)
	for _, check := range []Check{
		{CheckedAt: now, Outcome: Success},
		succeeded(now, -time.Nanosecond),
		{CheckedAt: now, Outcome: Failure, ErrorCategory: CategoryTimeout, Latency: &zero},
		{CheckedAt: now, Outcome: Failure, ErrorCategory: CategoryXrayStart},
		{CheckedAt: now, Outcome: Failure, ErrorCategory: "synthetic-private-token"},
		{CheckedAt: now, Outcome: "synthetic-private-token"},
		failed(time.Time{}),
	} {
		if err := store.RecordCheck(t.Context(), subscriptionName, id, testTarget, check); err != ErrInvalid {
			t.Fatalf("invalid check returned %v", err)
		}
	}
	if err := store.RecordCheck(t.Context(), subscriptionName, "missing-fixture-id", testTarget, failed(now)); err != ErrNotFound {
		t.Fatalf("missing node returned %v", err)
	}
	if got := statistics(t, store, id, testTarget, now); got.Total != 0 {
		t.Fatal("invalid observations must not produce statistics")
	}
}

func TestConcurrentStoresPreserveCounts(t *testing.T) {
	dir, first, id := fixtureStore(t)
	second := openStore(t, dir)
	now := fixtureTime()
	const writers, perWriter = 6, 12
	ctx := t.Context()
	done := make(chan error, writers)
	var workers sync.WaitGroup
	for i := range writers {
		store := first
		if i%2 == 0 {
			store = second
		}
		workers.Go(func() {
			for range perWriter {
				if err := store.RecordCheck(ctx, subscriptionName, id, testTarget, succeeded(now, time.Millisecond)); err != nil {
					done <- err
					return
				}
			}
		})
	}
	workers.Wait()
	close(done)
	for err := range done {
		t.Errorf("concurrent check: %v", err)
	}
	stats := statistics(t, first, id, testTarget, now)
	if stats.Total != writers*perWriter || stats.Successes != writers*perWriter || stats.SuccessfulLatencySum != writers*perWriter*time.Millisecond {
		t.Fatal("concurrent writers lost observations or counts")
	}
	if count, err := second.PruneChecks(ctx, now.Add(8*24*time.Hour)); err != nil || count != writers*perWriter {
		t.Fatalf("measurement rows from concurrent writers = %d, %v", count, err)
	}
}

func TestNormalizeTarget(t *testing.T) {
	for input, want := range map[string]string{
		"HTTPS://TARGET.EXAMPLE.INVALID:0443":                        "https://target.example.invalid/",
		"https://TARGET.EXAMPLE.INVALID:08443/a%2Fb?token=synthetic": "https://target.example.invalid:8443/a%2Fb?token=synthetic",
		"https://[2001:0DB8:0:0:0:0:0:1]:443?":                       "https://[2001:db8::1]/?",
	} {
		if got, err := NormalizeTarget(input); err != nil || got != want {
			t.Errorf("normalize(%q) = %q, %v, want %q", input, got, err, want)
		}
	}
	for _, invalid := range []string{
		"http://example.invalid", "https://example.invalid#fragment", "https://user:secret@example.invalid", "https://%zz", "https:example.invalid",
		"https://example.invalid:65536", "https://example.invalid:0", "https://example.invalid:", "https://::1", "https://[example.invalid]",
	} {
		if _, err := NormalizeTarget(invalid); err != ErrInvalid {
			t.Errorf("invalid target returned %v", err)
		}
	}
}
