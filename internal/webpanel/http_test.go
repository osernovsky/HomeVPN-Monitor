package webpanel

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/status"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/testxray"
)

func request(handler http.Handler, method, path string) *httptest.ResponseRecorder {
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, httptest.NewRequest(method, "http://127.0.0.1:18080"+path, nil))
	return out
}

func TestEmbeddedReadOnlyRoutes(t *testing.T) {
	h := NewHandler(t.TempDir(), status.Settings{}, "", netip.AddrPort{})
	for _, test := range []struct{ path, mediaType, text string }{
		{"/", "text/html", "HomeVPN Monitor"}, {"/assets/panel.css", "text/css", "font-variant-numeric"},
		{"/assets/panel.mjs", "text/javascript", "textContent"}, {"/assets/model.mjs", "text/javascript", "serializeRefresh"},
	} {
		response := request(h, http.MethodGet, test.path)
		if response.Code != 200 || !strings.HasPrefix(response.Header().Get("Content-Type"), test.mediaType) || !strings.Contains(response.Body.String(), test.text) {
			t.Fatalf("route %s did not serve its embedded resource", test.path)
		}
		if strings.Contains(response.Body.String(), "innerHTML") || response.Header().Get("Cache-Control") != "no-store" ||
			!strings.Contains(response.Header().Get("Content-Security-Policy"), "script-src 'self'") || response.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatal("embedded resources lack private browser protections")
		}
	}
	if response := request(h, http.MethodHead, "/"); response.Code != 200 || response.Body.Len() != 0 {
		t.Fatal("HEAD on a static route did not suppress the body")
	}
	for _, pair := range []struct {
		method, path string
		code         int
	}{
		{"GET", "/assets/", 404}, {"GET", "/assets/../go.mod", 404}, {"GET", "/unknown-private-path", 404},
		{"GET", "/api/snapshot?target=private-value", 400}, {"POST", "/api/snapshot", 405}, {"OPTIONS", "/api/snapshot", 405},
	} {
		response := request(h, pair.method, pair.path)
		if response.Code != pair.code || strings.Contains(response.Body.String(), "private-") || response.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatal("unexpected private route or unsafe diagnostic")
		}
	}
	r := httptest.NewRequest("GET", "http://localhost:8080/api/snapshot", strings.NewReader("private-body"))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 || strings.Contains(w.Body.String(), "private-body") {
		t.Fatal("a request body reached the snapshot")
	}
}

func TestLoopbackAndBrowserOriginGuards(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8380", "localhost:8080", "[::1]:0", "192.168.50.10:8080", "[fd00::10]:8080"} {
		if _, err := ListenAddress(address); err != nil {
			t.Fatalf("private or loopback address rejected: %s", address)
		}
	}
	for _, address := range []string{"0.0.0.0:8080", "[::]:8080", "192.0.2.1:8080", ":8080", "public.example.invalid:8080", "127.0.0.1:65536"} {
		if _, err := ListenAddress(address); err == nil {
			t.Fatalf("unsafe or invalid listener accepted: %s", address)
		}
	}
	h := NewHandler(t.TempDir(), status.Settings{}, "", netip.AddrPort{})
	for _, test := range []struct{ host, origin, fetchSite string }{
		{"other.example.invalid", "", ""}, {"127.0.0.1:8080", "http://other.example.invalid", ""},
		{"localhost:8080", "", "cross-site"}, {"localhost:8080", "null", ""},
		{"localhost:8080", "http://localhost:3000", "same-site"},
	} {
		r := httptest.NewRequest("GET", "http://"+test.host+"/api/snapshot", nil)
		if test.origin != "" {
			r.Header.Set("Origin", test.origin)
		}
		r.Header.Set("Sec-Fetch-Site", test.fetchSite)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 || w.Header().Get("Access-Control-Allow-Origin") != "" || strings.Contains(w.Body.String(), "example.invalid") {
			t.Fatal("cross-site or invalid host request reached the snapshot")
		}
	}
}

func TestSnapshotUsesStoreAndTreatsNodeNameAsData(t *testing.T) {
	const name = `<img src=x onerror="window.syntheticXSS=true">`
	const id = "00000000-0000-4000-8000-000000000021"
	const target = "https://target.example.invalid/private-path?token=private-query"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "vless://%s@private-endpoint.example.invalid:443?type=ws&security=tls#%s\n", id, url.PathEscape(name))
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
	if _, err := writer.RefreshSubscription(t.Context(), "fixture", server.URL+"/private-subscription", testxray.Importer(roots)); err != nil {
		t.Fatal(err)
	}
	nodes, err := writer.ActiveNodes(t.Context(), "fixture")
	if err != nil || len(nodes) != 1 {
		t.Fatal("fixture did not import")
	}
	delay := 100 * time.Millisecond
	for _, check := range []storage.Check{
		{CheckedAt: time.Now().Add(-time.Minute), Outcome: storage.Success, Latency: &delay},
		{CheckedAt: time.Now().Add(-time.Second), Outcome: storage.Failure, ErrorCategory: storage.CategoryTimeout},
	} {
		if err := writer.RecordCheck(t.Context(), "fixture", nodes[0].ID, target, check); err != nil {
			t.Fatal(err)
		}
	}
	h := NewHandler(dir, status.Settings{Subscription: "fixture", Target: target, Interval: 5 * time.Minute}, "", netip.AddrPort{})
	response := request(h, http.MethodGet, "/api/snapshot")
	var snapshot status.Snapshot
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &snapshot) != nil || len(snapshot.Nodes) != 1 {
		t.Fatalf("snapshot route returned status %d", response.Code)
	}
	got := snapshot.Nodes[0]
	if got.Name != name || got.State != storage.Failure || got.LastLatencyMS != nil || got.Windows.Week.Valid != 2 ||
		got.AverageLatency1HMS == nil || *got.AverageLatency1HMS != 100 || got.Successful1H != 1 ||
		got.Windows.Week.FailurePercent == nil || *got.Windows.Week.FailurePercent != 50 || snapshot.Target != "https://target.example.invalid/" {
		t.Fatal("snapshot changed the existing numeric or node contract")
	}
	for _, marker := range []string{"<img", id, "vless://", "private-endpoint", "private-query", "private-path", "private-subscription", dir} {
		if strings.Contains(response.Body.String(), marker) {
			t.Fatal("snapshot leaked a fixture or contained active markup")
		}
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" ||
		response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatal("snapshot response lacks private JSON headers")
	}
	attached, err := sql.Open("sqlite", filepath.Join(dir, "homevpn.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer attached.Close()
	reserved, err := attached.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer reserved.Close()
	if _, err := reserved.ExecContext(t.Context(), "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	defer reserved.ExecContext(t.Context(), "ROLLBACK")
	if busy := request(h, http.MethodGet, "/api/snapshot"); busy.Code != 503 || !strings.Contains(busy.Body.String(), `"error_category":"storage_busy"`) {
		t.Fatal("SQLite busy did not return a fixed retryable category")
	}
}

func TestMissingDatabaseAndConcurrentReadLimit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-fixture")
	response := request(NewHandler(dir, status.Settings{}, "", netip.AddrPort{}), http.MethodGet, "/api/snapshot")
	if response.Code != 503 || !strings.Contains(response.Body.String(), `"error_category":"storage_missing"`) || strings.Contains(response.Body.String(), dir) {
		t.Fatal("missing storage did not return a fixed diagnostic")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("web reader created its state directory")
	}
	started, release := make(chan struct{}, concurrentSnapshots), make(chan struct{})
	defer close(release)
	h := &handler{
		slots: make(chan struct{}, concurrentSnapshots),
		capture: func(ctx context.Context) (status.Snapshot, error) {
			started <- struct{}{}
			select {
			case <-release:
				return status.Snapshot{}, nil
			case <-ctx.Done():
				return status.Snapshot{}, ctx.Err()
			}
		},
	}
	for range concurrentSnapshots {
		go request(h, http.MethodGet, "/api/snapshot")
	}
	for range concurrentSnapshots {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("snapshot did not claim its concurrency slot")
		}
	}
	if busy := request(h, http.MethodGet, "/api/snapshot"); busy.Code != 503 || !strings.Contains(busy.Body.String(), "snapshot_busy") {
		t.Fatal("a third concurrent request was not bounded")
	}
}
