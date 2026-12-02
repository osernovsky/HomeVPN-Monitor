package status

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/testxray"
)

func TestCaptureNumericContract(t *testing.T) {
	const privateUUID = "00000000-0000-4000-8000-000000000014"
	const target = "https://TARGET.example.invalid:443/private-path-secret?token=private-query-secret"
	const secondTarget = "https://target.example.invalid/private-path-secret?token=another-secret"
	const localLabel = "Local label 192.0.2.147"
	names := []string{"Fresh", "Stale", "Failure", "Unsupported", "Infrastructure", "Cancelled", "Skipped", localLabel}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for i, name := range names {
			security := "tls"
			if name == "Unsupported" {
				security = "none"
			}
			fmt.Fprintf(w, "vless://%s@private-node-%d.example.invalid:443?type=ws&security=%s#%s\n",
				privateUUID, i, security, url.PathEscape(name))
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	dir := filepath.Join(t.TempDir(), "state")
	writer, err := storage.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	if _, err := writer.RefreshSubscription(t.Context(), "fixture", server.URL+"/private-source-secret", testxray.Importer(roots)); err != nil {
		t.Fatal(err)
	}
	nodes, err := writer.ActiveNodes(t.Context(), "fixture")
	if err != nil || len(nodes) != len(names) {
		t.Fatalf("fixture import returned %d nodes, %v", len(nodes), err)
	}
	ids := make(map[string]string)
	for _, node := range nodes {
		ids[node.Name] = node.ID
	}
	now := time.Date(2026, 2, 3, 14, 0, 0, 500, time.FixedZone("fixture", 3*60*60))
	record := func(name, target string, check storage.Check) {
		t.Helper()
		if err := writer.RecordCheck(t.Context(), "fixture", ids[name], target, check); err != nil {
			t.Fatal(err)
		}
	}
	success := func(when time.Time, delay time.Duration) storage.Check {
		return storage.Check{CheckedAt: when, Outcome: storage.Success, Latency: &delay}
	}
	record("Fresh", target, success(now.Add(-time.Hour), 2*time.Millisecond))
	record("Fresh", target, success(now.Add(-10*time.Minute), 1501*time.Microsecond))
	record("Stale", target, success(now.Add(-10*time.Minute-time.Nanosecond), 7*time.Millisecond))
	record("Failure", target, success(now.Add(-48*time.Hour), 9*time.Millisecond))
	record("Failure", target, storage.Check{CheckedAt: now, Outcome: storage.Failure, ErrorCategory: storage.CategoryTimeout})
	record("Unsupported", target, storage.Check{CheckedAt: now, Outcome: storage.Unsupported, ErrorCategory: storage.CategoryXrayConfig})
	record("Infrastructure", target, storage.Check{CheckedAt: now, Outcome: storage.Infrastructure, ErrorCategory: storage.CategoryXrayStart})
	record("Cancelled", target, storage.Check{CheckedAt: now, Outcome: storage.Cancelled, ErrorCategory: storage.CategoryCancelled})
	record("Skipped", target, storage.Check{CheckedAt: now, Outcome: storage.Skipped, ErrorCategory: storage.CategoryControl})
	record(localLabel, secondTarget, success(now, time.Millisecond))
	reader, err := storage.OpenReader(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	settings := Settings{Subscription: "fixture", Target: target, Interval: 5 * time.Minute}
	got, err := Capture(t.Context(), reader, settings, now)
	if err != nil {
		t.Fatal(err)
	}
	want := Summary{Active: 8, Success: 2, Failure: 1, Unsupported: 1, Unknown: 1, Infrastructure: 1, Cancelled: 1, Skipped: 1, Stale: 1, ValidLifetime: 5}
	if got.GeneratedAt != now.UTC() || got.Target != "https://target.example.invalid/" || got.IntervalMS != 300000 || got.StaleAfterMS != 600000 || got.Summary != want {
		t.Fatalf("invalid snapshot summary: %+v", got.Summary)
	}
	byName := make(map[string]Node)
	for _, node := range got.Nodes {
		if node.ID != ids[node.Name] || node.Transport != "ws" {
			t.Fatal("snapshot did not use the imported display metadata and identity")
		}
		byName[node.Name] = node
	}
	fresh := byName["Fresh"]
	if fresh.Stale || fresh.LastCheckedAt == nil || *fresh.LastCheckedAt != now.Add(-10*time.Minute).UTC() || fresh.LastLatencyMS == nil || *fresh.LastLatencyMS != 1.501 ||
		fresh.AverageLatencyMS == nil || *fresh.AverageLatencyMS != 1.7505 ||
		fresh.AverageLatency1HMS == nil || *fresh.AverageLatency1HMS != 1.7505 || fresh.Successful1H != 2 || fresh.Windows.Hour.Valid != 2 ||
		fresh.Windows.Hour.FailurePercent == nil || *fresh.Windows.Hour.FailurePercent != 0 || fresh.LastErrorCategory != nil {
		t.Fatal("fresh success lost precision, the inclusive hour boundary, or its last observation")
	}
	if stale := byName["Stale"]; !stale.Stale || stale.State != storage.Success || stale.LifetimeSuccesses != 1 {
		t.Fatal("staleness changed the previously successful outcome")
	}
	failure := byName["Failure"]
	if failure.State != storage.Failure || failure.LastLatencyMS != nil || failure.AverageLatencyMS == nil || *failure.AverageLatencyMS != 9 ||
		failure.LastErrorCategory == nil || *failure.LastErrorCategory != storage.CategoryTimeout ||
		failure.Windows.Hour.Valid != 1 || !hasPercent(failure.Windows.Hour, 100) ||
		failure.Windows.Day.Valid != 1 || !hasPercent(failure.Windows.Day, 100) ||
		failure.Windows.Week.Valid != 2 || !hasPercent(failure.Windows.Week, 50) ||
		failure.LifetimeFailures != 1 || failure.LifetimeSuccesses != 1 || failure.Successful1H != 0 || failure.AverageLatency1HMS != nil {
		t.Fatal("last failure was confused with earlier successful latency or the wrong window")
	}
	for _, name := range []string{"Unsupported", "Infrastructure", "Cancelled", "Skipped", localLabel} {
		node := byName[name]
		if node.AverageLatencyMS != nil || node.LastLatencyMS != nil || node.Windows != (Windows{}) || node.LifetimeFailures != 0 || node.LifetimeSuccesses != 0 {
			t.Fatal("an excluded or unknown outcome contributed to valid statistics")
		}
	}
	if unsupported := byName["Unsupported"]; unsupported.State != storage.Unsupported || unsupported.Security != "none" {
		t.Fatal("an incompatible unencrypted WebSocket was not retained in the snapshot")
	}
	if unknown := byName[localLabel]; unknown.State != Unknown || unknown.LastCheckedAt != nil || unknown.LastErrorCategory != nil || unknown.Stale {
		t.Fatal("a node with no selected-target observations did not remain unknown")
	}
	body, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"vless://", privateUUID, "private-node-", "private-source-secret", "private-path-secret", "private-query-secret", "another-secret"} {
		if strings.Contains(string(body), forbidden) {
			t.Fatal("the JSON exposed a private fixture outside its display label")
		}
	}
	for _, nullField := range []string{`"last_checked_at":null`, `"last_latency_ms":null`, `"average_latency_ms":null`, `"average_latency_1h_ms":null`, `"successful_1h":0`, `"failure_percent":null`, `"last_error_category":null`} {
		if !strings.Contains(string(body), nullField) {
			t.Fatal("the JSON omitted a required nullable field")
		}
	}
	settings.StaleAfter = 11 * time.Minute
	if later, err := Capture(t.Context(), reader, settings, now); err != nil || later.Summary.Stale != 0 || later.StaleAfterMS != 660000 {
		t.Fatal("a custom staleness threshold did not override the default")
	}
	settings.Target = secondTarget
	if alternate, err := Capture(t.Context(), reader, settings, now); err != nil || alternate.Target != got.Target || alternate.Summary.Success != 1 ||
		alternate.Summary.Unknown != 7 || alternate.Summary.ValidLifetime != 1 {
		t.Fatal("target series with the same displayed origin shared statistics")
	}
	if !strings.Contains(string(body), `"average_latency_1h_ms":1.7505,"successful_1h":2`) {
		t.Fatal("JSON did not expose the exact hourly latency and count of successful observations")
	}
}

func hasPercent(window Window, want float64) bool {
	return window.FailurePercent != nil && *window.FailurePercent == want
}
