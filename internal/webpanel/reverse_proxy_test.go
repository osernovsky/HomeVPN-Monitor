package webpanel

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/monitorconfig"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
)

func TestHTTPSReverseProxyFullManagement(t *testing.T) {
	const target = "https://vpn.example.invalid/initial?token=synthetic-target"
	state, err := os.MkdirTemp("", "hvm-proxy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(state) })
	h, store, upstream := testManagement(t, state, target, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/original":
			fmt.Fprintln(w, fixtureA)
		case "/replacement":
			fmt.Fprintln(w, fixtureA2+"\n"+fixtureB+"\n"+fixtureC)
		default:
			http.NotFound(w, r)
		}
	})
	if _, err := store.RefreshSubscription(t.Context(), managementSub, upstream+"/original?token=synthetic-source", h.manage.importer); err != nil {
		t.Fatal(err)
	}
	latency := 37 * time.Millisecond
	if err := store.RecordCheck(t.Context(), managementSub, nodeID(t, fixtureA), target,
		storage.Check{CheckedAt: time.Now(), Outcome: storage.Success, Latency: &latency}); err != nil {
		t.Fatal(err)
	}
	watcher, err := monitorconfig.StartWatcher(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(watcher.Close)
	watcher.Confirm(monitorconfig.Confirmation{Subscription: managementSub, Settings: monitorconfig.Settings{
		Interval: 5 * time.Minute, Parallelism: 3, Timeout: 10 * time.Second,
		ControlURL: "https://control.example.invalid/", VPNURL: target,
	}})

	proxy := httptest.NewUnstartedServer(nil)
	t.Cleanup(proxy.Close)
	origin := "https://" + proxy.Listener.Addr().String()
	// Give the proxy and a direct client different real TCP source addresses.
	// The loopback range works without a firewall or an interface change on DEV.
	_, h.access, err = ConfigureAccess("127.0.0.1:0", origin, []string{"127.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	var backendCalls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendCalls.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("test proxy forwarded Basic Authorization")
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(backend.Close)
	up, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}, Timeout: 2 * time.Second}
	transport := &http.Transport{DialContext: dialer.DialContext}
	t.Cleanup(transport.CloseIdleConnections)
	forward := &httputil.ReverseProxy{Transport: transport, ErrorLog: log.New(io.Discard, "", 0), Rewrite: func(req *httputil.ProxyRequest) {
		req.SetURL(up)
		req.Out.Host = req.In.Host
		req.Out.Header.Del("Authorization")
		req.SetXForwarded()
	}}
	proxy.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "synthetic-operator" || pass != "synthetic-password" {
			w.Header().Set("WWW-Authenticate", `Basic realm="synthetic reverse proxy"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		forward.ServeHTTP(w, r)
	})
	proxy.StartTLS()
	client := proxy.Client()
	client.Timeout = 10 * time.Second
	csrf := ""
	makeRequest := func(method, path, body string) *http.Request {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, origin+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("synthetic-operator", "synthetic-password")
		if method == http.MethodPost {
			req.Header.Set("Origin", origin)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("X-CSRF-Token", csrf)
			req.Header.Set("Content-Type", "application/json")
		}
		return req
	}
	request := func(client *http.Client, req *http.Request, code int) string {
		t.Helper()
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != code || (req.URL.Scheme == "https" && resp.TLS == nil) {
			t.Fatalf("%s %s returned HTTP %d, want %d", req.Method, req.URL.Path, resp.StatusCode, code)
		}
		if code != 401 && (resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Access-Control-Allow-Origin") != "" ||
			!strings.Contains(resp.Header.Get("Content-Security-Policy"), "connect-src 'self'")) {
			t.Fatal("proxied response lost its browser protections")
		}
		return string(data)
	}
	for _, route := range []struct{ method, path string }{
		{"GET", "/"}, {"GET", "/assets/panel.css"}, {"GET", "/assets/panel.mjs"}, {"GET", "/api/snapshot"}, {"GET", "/api/settings"},
		{"POST", "/api/settings/monitoring"}, {"POST", "/api/settings/subscription"}, {"POST", "/api/nodes/copy"},
	} {
		req := makeRequest(route.method, route.path, "")
		req.Header.Del("Authorization")
		request(client, req, 401)
	}
	if backendCalls.Load() != 0 {
		t.Fatal("an unauthenticated request reached the backend")
	}
	if markup := request(client, makeRequest("GET", "/", ""), 200); !strings.Contains(markup, "HomeVPN Monitor") {
		t.Fatal("the panel did not open over HTTPS")
	}
	request(client, makeRequest("GET", "/assets/settings.mjs", ""), 200)
	var view settingsView
	if err := json.Unmarshal([]byte(request(client, makeRequest("GET", "/api/settings", ""), 200)), &view); err != nil || view.CSRFToken == "" {
		t.Fatal("the proxied settings did not provide a CSRF token")
	}
	csrf = view.CSRFToken
	for _, tweak := range []func(*http.Request){
		func(r *http.Request) {
			r.Host = "elsewhere.example.invalid"
			r.Header.Set("X-Forwarded-Host", proxy.Listener.Addr().String())
		},
		func(r *http.Request) {
			r.Header.Set("Origin", "http://"+r.Host)
			r.Header.Set("X-Forwarded-Proto", "https")
		},
		func(r *http.Request) { r.Header.Set("Origin", "https://elsewhere.example.invalid") },
		func(r *http.Request) { r.Header.Del("Origin") },
		func(r *http.Request) { r.Header.Add("Origin", origin) },
		func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		func(r *http.Request) { r.Header.Set("X-CSRF-Token", "wrong-token") },
	} {
		req := makeRequest("POST", "/api/settings/subscription", `{}`)
		tweak(req)
		request(client, req, 403)
	}
	direct, err := http.NewRequestWithContext(t.Context(), "GET", backend.URL+"/api/settings", nil)
	if err != nil {
		t.Fatal(err)
	}
	direct.Host = proxy.Listener.Addr().String()
	direct.Header.Set("Origin", origin)
	direct.Header.Set("Forwarded", fmt.Sprintf("for=127.0.0.2;host=%q;proto=https", direct.Host))
	direct.Header.Set("X-Forwarded-For", "127.0.0.2")
	direct.Header.Set("X-Forwarded-Host", direct.Host)
	direct.Header.Set("X-Forwarded-Proto", "https")
	direct.Header.Set("X-Real-IP", "127.0.0.2")
	request(backend.Client(), direct, 403)
	request(client, makeRequest("POST", "/api/settings/subscription", strings.Repeat("x", requestLimit+1)), 413)
	request(client, makeRequest("GET", "/api/settings/subscription", ""), 405)

	if snap := request(client, makeRequest("GET", "/api/snapshot", ""), 200); !strings.Contains(snap, `"average_latency_ms":37`) ||
		strings.Contains(snap, "vless://") || strings.Contains(snap, "synthetic-target") {
		t.Fatal("proxied statistics did not match the authorized series or exposed a secret")
	}
	newMonitoring := `{"revision":"","interval_minutes":7,"parallelism":4,"timeout_seconds":12,` +
		`"control_url":"https://new-control.example.invalid/fixture","vpn_url":"https://new-target.example.invalid/fixture?key=synthetic-secret"}`
	if pending := request(client, makeRequest("POST", "/api/settings/monitoring", newMonitoring), 200); !strings.Contains(pending, `"state":"pending"`) || strings.Contains(pending, "synthetic-secret") {
		t.Fatal("the proxy lost pending application or exposed a private target")
	}
	if snap := request(client, makeRequest("GET", "/api/snapshot", ""), 200); !strings.Contains(snap, `"average_latency_ms":37`) {
		t.Fatal("an unconfirmed target already affected the snapshot")
	}
	if report := request(client, makeRequest("POST", "/api/settings/subscription", `{}`), 200); !strings.Contains(report, `"accepted":1`) {
		t.Fatal("refresh of the saved source failed through the proxy")
	}
	change := fmt.Sprintf(`{"url":%q}`, upstream+"/replacement?token=synthetic-replacement")
	var report storage.ImportCounts
	if err := json.Unmarshal([]byte(request(client, makeRequest("POST", "/api/settings/subscription", change), 200)), &report); err != nil ||
		!report.Committed || report.Accepted != 2 || report.ParserRejected != 1 {
		t.Fatal("subscription replacement did not retain the shared compatibility filter")
	}
	id := fmt.Sprintf(`{"id":%q}`, nodeID(t, fixtureA))
	var copied map[string]string
	if err := json.Unmarshal([]byte(request(client, makeRequest("POST", "/api/nodes/copy", id), 200)), &copied); err != nil || copied["uri"] != fixtureA2 {
		t.Fatal("authorized copy did not return the exact latest URI")
	}
	for _, endpoint := range []string{"/", "/api/settings", "/api/snapshot"} {
		if body := request(client, makeRequest("GET", endpoint, ""), 200); strings.Contains(body, "vless://") || strings.Contains(body, "synthetic-replacement") {
			t.Fatal("an ordinary proxied response exposed a private value")
		}
	}
}
