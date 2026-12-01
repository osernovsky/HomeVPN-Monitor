package webpanel

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/monitorconfig"
	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/status"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
	"github.com/osernovsky/HomeVPN-Monitor/internal/testxray"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

const (
	fixtureHTTP   = "http://127.0.0.1:18080"
	managementSub = "managed-fixture"
	fixtureA      = "vless://00000000-0000-4000-8000-000000000022@a.example.invalid:443?security=tls&type=ws#A"
	fixtureA2     = "vless://00000000-0000-4000-8000-000000000022@a.example.invalid:443?type=ws&security=tls#Renamed"
	fixtureB      = "vless://00000000-0000-4000-8000-000000000023@b.example.invalid:443?type=kcp&security=tls#B"
	fixtureC      = "vless://00000000-0000-4000-8000-000000000024@c.example.invalid:443?type=grpc&security=tls#C"
	fixtureD      = "vless://00000000-0000-4000-8000-000000000025@d.example.invalid:443?type=ws&security=none#D"
)

func testManagement(t *testing.T, dir, target string, upstream http.HandlerFunc) (*handler, *storage.Store, string) {
	t.Helper()
	server := httptest.NewTLSServer(upstream)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	importer := testxray.Importer(roots)
	writer, err := storage.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	return newHandler(dir, status.Settings{Subscription: managementSub, Target: target, Interval: 5 * time.Minute}, importer), writer, server.URL
}

func TestPrivateLANAccess(t *testing.T) {
	const authority = "192.168.50.10:8080"
	const origin = "http://" + authority
	h := NewHandler(t.TempDir(), status.Settings{Subscription: managementSub}, "", netip.MustParseAddrPort(authority))
	send := func(method, path, host, source, requestOrigin, token string) *httptest.ResponseRecorder {
		t.Helper()
		var body *strings.Reader
		if method == http.MethodPost {
			body = strings.NewReader("{}")
		} else {
			body = strings.NewReader("")
		}
		req := httptest.NewRequest(method, origin+path, body)
		req.Host, req.RemoteAddr = host, source
		req.Header.Set("X-Forwarded-Host", authority)
		if requestOrigin != "" {
			req.Header.Set("Origin", requestOrigin)
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-CSRF-Token", token)
		}
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		return out
	}
	for _, source := range []string{"192.168.50.20:1234", "100.64.0.6:4321"} {
		if got := send(http.MethodGet, "/", authority, source, "", "").Code; got != 200 {
			t.Fatalf("private client received %d", got)
		}
	}
	const source = "192.168.50.20:1234"
	view := typedResponse[settingsView](t, send(http.MethodGet, "/api/settings", authority, source, "", ""), 200)
	if view.CSRFToken == "" {
		t.Fatal("missing CSRF token")
	}
	for _, check := range []struct {
		host, requestOrigin, token string
		want                       int
	}{
		{authority, origin, view.CSRFToken, 400}, // The empty copy payload reaches validation.
		{authority, origin, "", 403},
		{authority, "http://example.invalid", view.CSRFToken, 403},
		{authority, "", view.CSRFToken, 403},
		{"example.invalid", origin, view.CSRFToken, 403},
		{"192.168.50.10:8081", origin, view.CSRFToken, 403},
	} {
		got := send(http.MethodPost, "/api/nodes/copy", check.host, source, check.requestOrigin, check.token).Code
		if got != check.want {
			t.Fatalf("got %d for host %s and origin %s, want %d", got, check.host, check.requestOrigin, check.want)
		}
	}
}

func typedResponse[T any](t *testing.T, response *httptest.ResponseRecorder, code int) T {
	t.Helper()
	var value T
	if response.Code != code || json.Unmarshal(response.Body.Bytes(), &value) != nil {
		t.Fatalf("HTTP returned %d, want %d", response.Code, code)
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("management response lacks private browser protections")
	}
	return value
}

func readSettings(t *testing.T, h http.Handler) settingsView {
	t.Helper()
	view := typedResponse[settingsView](t, request(h, http.MethodGet, "/api/settings"), 200)
	if len(view.CSRFToken) < 16 {
		t.Fatal("missing CSRF token")
	}
	return view
}

func adminPost(h http.Handler, path, token string, value any) *httptest.ResponseRecorder {
	data, _ := json.Marshal(value)
	req := httptest.NewRequest(http.MethodPost, fixtureHTTP+path, strings.NewReader(string(data)))
	req.Header.Set("Origin", fixtureHTTP)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", token)
	out := httptest.NewRecorder()
	h.ServeHTTP(out, req)
	return out
}

func TestManagementHTTPRejectsCrossOriginAndMalformedBodies(t *testing.T) {
	h := NewHandler(filepath.Join(t.TempDir(), "missing"), status.Settings{Subscription: managementSub}, "", netip.AddrPort{})
	token := readSettings(t, h).CSRFToken
	for _, spec := range []struct {
		host, origin, csrf, media, body string
		chunked                         bool
		code                            int
	}{
		{"", "", token, "application/json", "{}", false, 403},
		{"", "http://example.invalid", token, "application/json", "{}", false, 403},
		{"http://example.invalid", fixtureHTTP, token, "application/json", "{}", false, 403},
		{"", fixtureHTTP, "", "application/json", "{}", false, 403},
		{"", fixtureHTTP, token, "application/x-www-form-urlencoded", "id=private-secret", false, 415},
		{"", fixtureHTTP, token, "application/json", `{"id":"private-secret","unknown":true}`, false, 400},
		{"", fixtureHTTP, token, "application/json", `{} {"id":"private-secret"}`, false, 400},
		{"", fixtureHTTP, token, "application/json", "null", false, 400},
		{"", fixtureHTTP, token, "application/json", strings.Repeat("x", requestLimit+1), false, 413},
		{"", fixtureHTTP, token, "application/json", strings.Repeat("x", requestLimit+1), true, 413},
	} {
		host := spec.host
		if host == "" {
			host = fixtureHTTP
		}
		req := httptest.NewRequest(http.MethodPost, host+"/api/nodes/copy", strings.NewReader(spec.body))
		req.Header.Set("Origin", spec.origin)
		req.Header.Set("Content-Type", spec.media)
		req.Header.Set("X-CSRF-Token", spec.csrf)
		if spec.chunked {
			req.ContentLength = -1
			req.TransferEncoding = []string{"chunked"}
		}
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		typedResponse[diagnostic](t, out, spec.code)
		if strings.Contains(out.Body.String(), "private-secret") {
			t.Fatal("an error echoed request data")
		}
	}
	for _, path := range []string{"/api/nodes/copy", "/api/settings/subscription", "/api/settings/monitoring"} {
		if out := request(h, http.MethodGet, path); out.Code != 405 || out.Header().Get("Allow") != "POST" {
			t.Fatal("an authenticated operation is available to GET")
		}
	}
	if out := request(h, http.MethodGet, "/api/settings?secret=private-secret"); out.Code != 400 {
		t.Fatal("an API endpoint accepted credentials in the request URL")
	}
}

func nodeID(t *testing.T, uri string) string {
	t.Helper()
	node, err := vless.Describe(uri)
	if err != nil {
		t.Fatal(err)
	}
	return node.ID
}

func TestWebImportPreservesHistorySourceAndOriginalURI(t *testing.T) {
	loading, release := make(chan struct{}), make(chan struct{})
	const target = "https://vpn.example.invalid/headers"
	dir := filepath.Join(t.TempDir(), "private-state")
	h, cli, base := testManagement(t, dir, target, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/initial":
			fmt.Fprintln(w, fixtureA+"\n"+fixtureB+"\n"+fixtureD+"\n"+fixtureA2+"\nss://synthetic@foreign.example.invalid:443")
		case "/unsupported":
			fmt.Fprintln(w, fixtureD)
		case "/slow":
			close(loading)
			select {
			case <-release:
				fmt.Fprintln(w, fixtureA2)
			case <-r.Context().Done():
			}
		case "/cli":
			fmt.Fprintln(w, fixtureC+"\n"+fixtureB)
		case "/return":
			fmt.Fprintln(w, fixtureA2+"\n"+fixtureB+"\n"+fixtureC)
		default:
			fmt.Fprintln(w, fixtureA+"\nvless://invalid")
		}
	})
	h.manage.importer = h.manage.importer.WithCompatibility(testxray.Engine{Check: func(_ context.Context, out vless.Outbound) probe.Code {
		if out.StreamSettings["security"] == "none" {
			return probe.XrayConfig
		}
		return probe.OK
	}}.Resolve)
	token := readSettings(t, h).CSRFToken
	refresh := func(source string) *httptest.ResponseRecorder {
		args := map[string]string{}
		if source != "" {
			args["url"] = base + source
		}
		return adminPost(h, "/api/settings/subscription", token, args)
	}
	if counts := typedResponse[storage.ImportCounts](t, refresh("/initial?key=synthetic-source"), 200); counts.Total != 5 || counts.New != 1 || counts.Accepted != 1 ||
		counts.Incompatible != 2 || counts.ParserRejected != 1 || counts.XrayRejected != 1 || counts.Foreign != 1 || counts.Duplicates != 1 || !counts.Committed {
		t.Fatal("initial web import lost its diagnostic counts")
	}
	view := readSettings(t, h)
	if view.Subscription.LastSuccessful == nil || !view.Subscription.HasSource {
		t.Fatal("an imported source and timestamp were not persisted")
	}
	if failure := typedResponse[diagnostic](t, refresh("/unsupported"), 422); failure.Category != string(subscription.ErrNoUsable) {
		t.Fatal("an all-rejected update succeeded or misreported the result")
	}
	if current := readSettings(t, h); !current.Subscription.LastSuccessful.Equal(*view.Subscription.LastSuccessful) ||
		current.Subscription.LastOperation.Counts.Committed || current.Subscription.LastOperation.Counts.Accepted != 0 || current.Subscription.LastOperation.Counts.XrayRejected != 1 {
		t.Fatal("an unsuccessful update replaced the success timestamp or claimed to store new nodes")
	}
	now, latency := time.Now(), 112*time.Millisecond
	id, unsupported := nodeID(t, fixtureA), nodeID(t, fixtureB)
	if err := cli.RecordCheck(t.Context(), managementSub, id, target,
		storage.Check{CheckedAt: now, Outcome: storage.Success, Latency: &latency}); err != nil {
		t.Fatal(err)
	}
	copyNode := func(id string) *httptest.ResponseRecorder {
		return adminPost(h, "/api/nodes/copy", token, map[string]string{"id": id})
	}
	if got := copyNode(unsupported); got.Code != 404 {
		t.Fatal("copy exposed an incompatible node")
	}
	if got := copyNode(nodeID(t, fixtureD)); got.Code != 404 {
		t.Fatal("copy exposed a link rejected by Xray")
	}
	other := newHandler(h.manage.dir, status.Settings{Subscription: "unrelated-fixture"}, h.manage.importer)
	otherToken := readSettings(t, other).CSRFToken
	if out := adminPost(other, "/api/nodes/copy", otherToken, map[string]string{"id": id}); out.Code != 404 {
		t.Fatal("copy allowed access from a different subscription")
	}
	for _, endpoint := range []string{"/", "/api/settings", "/api/snapshot"} {
		body := request(h, http.MethodGet, endpoint).Body.String()
		if strings.Contains(body, "vless://") || strings.Contains(body, "synthetic-source") || strings.Contains(body, "a.example.invalid") || strings.Contains(body, unsupported) {
			t.Fatal("list, settings or markup carried a stored secret")
		}
	}

	late := make(chan *httptest.ResponseRecorder, 1)
	go func() { late <- refresh("/slow") }()
	select {
	case <-loading:
	case <-time.After(5 * time.Second):
		t.Fatal("the web importer didn't reach the upstream fixture")
	}
	if !readSettings(t, h).Importing || refresh("").Code != 409 {
		t.Fatal("duplicate web operations were not serialized")
	}
	// The separate writer uses the CLI's actual storage entry point while
	// the web request is in flight.
	if report, err := cli.RefreshSubscription(t.Context(), managementSub, base+"/cli", h.manage.importer); err != nil || report.Changes.Disappeared != 1 {
		t.Fatalf("the independent import was blocked or failed: %v", err)
	}
	close(release)
	select {
	case out := <-late:
		if result := typedResponse[diagnostic](t, out, 409); result.Category != string(storage.ErrStale) {
			t.Fatal("the old importer overwrote the new composition")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the old importer didn't return")
	}
	fromCLI := readSettings(t, h)
	if fromCLI.Subscription.LastSuccessful == nil || fromCLI.Subscription.LastSuccessful.Before(*view.Subscription.LastSuccessful) {
		t.Fatal("the CLI commit did not record its successful timestamp")
	}
	if got := copyNode(id); got.Code != 404 {
		t.Fatal("copy accepted a disappeared node")
	}
	typedResponse[diagnostic](t, refresh("/broken?key=synthetic-bad-source"), 422)
	failed := readSettings(t, h)
	if !failed.Subscription.LastSuccessful.Equal(*fromCLI.Subscription.LastSuccessful) ||
		failed.Subscription.LastOperation.Category != string(subscription.ErrInvalid) {
		t.Fatal("failed replacement lost the previous timestamp or latest result")
	}
	if counts := typedResponse[storage.ImportCounts](t, refresh(""), 200); counts.Existing != 1 {
		t.Fatal("failed replacement removed the saved source")
	}
	if counts := typedResponse[storage.ImportCounts](t, refresh("/return"), 200); counts.Returned != 1 {
		t.Fatal("the reappearing node was interpreted as a replacement")
	}
	if got := typedResponse[map[string]string](t, copyNode(id), 200)["uri"]; got != fixtureA2 {
		t.Fatal("copy did not return the exact latest URI")
	}
	got, err := cli.Statistics(t.Context(), managementSub, id, target, time.Now())
	if err != nil || got.Total != 1 || got.AverageLatency == nil || *got.AverageLatency != latency {
		t.Fatal("web refresh damaged the returning node's accumulated history")
	}
}

func TestSettingsShowLiveRevisionAndUseItsExactTarget(t *testing.T) {
	dir, err := os.MkdirTemp("", "hvm-web-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	const oldVPN = "https://vpn.example.invalid/private?key=synthetic-old"
	const newVPN = "https://vpn.example.invalid/private?key=synthetic-new"
	h, writer, base := testManagement(t, dir, oldVPN, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, fixtureA) })
	if _, err := writer.RefreshSubscription(t.Context(), managementSub, base, h.manage.importer); err != nil {
		t.Fatal(err)
	}
	id, delay := nodeID(t, fixtureA), time.Second
	if err := writer.RecordCheck(t.Context(), managementSub, id, oldVPN,
		storage.Check{CheckedAt: time.Now(), Outcome: storage.Success, Latency: &delay}); err != nil {
		t.Fatal(err)
	}
	unknown := readSettings(t, h)
	if unknown.Monitoring.State != "unknown" || unknown.Monitoring.Applied != nil || unknown.Monitoring.Saved != nil {
		t.Fatal("a stopped or legacy watcher advertised confirmed defaults")
	}
	watch, err := monitorconfig.StartWatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(watch.Close)
	original := monitorconfig.Settings{Interval: 5 * time.Minute, Parallelism: 3, Timeout: 10 * time.Second,
		ControlURL: "https://control.example.invalid/path?secret=synthetic-query", VPNURL: oldVPN}
	watch.Confirm(monitorconfig.Confirmation{Subscription: managementSub, Settings: original})
	body := map[string]any{"revision": "", "interval_minutes": 2, "parallelism": 6, "timeout_seconds": 18, "vpn_url": newVPN}
	save := func() *httptest.ResponseRecorder {
		return adminPost(h, "/api/settings/monitoring", unknown.CSRFToken, body)
	}
	body["parallelism"] = 17
	typedResponse[diagnostic](t, save(), 400)
	if _, err := monitorconfig.Load(dir); err != monitorconfig.ErrMissing {
		t.Fatal("invalid values reached the saved file")
	}
	body["parallelism"] = 6
	pending := typedResponse[monitoringView](t, save(), 200)
	if pending.State != "pending" || pending.Applied.IntervalMinutes != 5 || pending.Saved.IntervalMinutes != 2 ||
		pending.Saved.VPNOrigin != "https://vpn.example.invalid/" || pending.Applied.Revision != "" {
		t.Fatal("a saved revision was presented as effective")
	}
	typedResponse[diagnostic](t, save(), 409)
	for _, marker := range []string{"private?", "synthetic-new", "synthetic-old", "synthetic-query"} {
		if strings.Contains(request(h, http.MethodGet, "/api/settings").Body.String(), marker) {
			t.Fatal("a settings projection exposed a target path or query")
		}
	}
	read := func() status.Snapshot {
		return typedResponse[status.Snapshot](t, request(h, http.MethodGet, "/api/snapshot"), 200)
	}
	if snap := read(); snap.Nodes[0].State != storage.Success || snap.IntervalMS != 300000 {
		t.Fatal("pending targets changed the displayed statistics")
	}
	doc, err := monitorconfig.Load(dir)
	if err != nil || doc.Settings.VPNURL != newVPN || doc.Settings.ControlURL != original.ControlURL {
		t.Fatal("saving did not retain the unchanged complete control URL")
	}
	watch.Confirm(monitorconfig.Confirmation{Subscription: managementSub, Revision: doc.Revision, Settings: doc.Settings})
	if v := readSettings(t, h).Monitoring; v.State != "applied" || v.Applied.Revision != doc.Revision {
		t.Fatal("live application was not acknowledged")
	}
	if snap := read(); snap.Nodes[0].State != status.Unknown || snap.Nodes[0].Windows.Week.FailurePercent != nil || snap.IntervalMS != 120000 {
		t.Fatal("the new target inherited the old target's history")
	}
	body["revision"], body["vpn_url"] = doc.Revision, oldVPN
	typedResponse[monitoringView](t, save(), 200)
	back, err := monitorconfig.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	watch.Confirm(monitorconfig.Confirmation{Subscription: managementSub, Revision: back.Revision, Settings: back.Settings})
	if snap := read(); snap.Nodes[0].State != storage.Success || snap.Nodes[0].LastLatencyMS == nil {
		t.Fatal("returning to the previous target did not recover its statistics")
	}
	watch.Confirm(monitorconfig.Confirmation{Subscription: managementSub, Revision: back.Revision, Settings: back.Settings, ReloadError: monitorconfig.ErrInvalid})
	if v := readSettings(t, h).Monitoring; v.State != "error" || v.Applied.Revision != back.Revision {
		t.Fatal("reload failure hid the last applied settings")
	}
}
