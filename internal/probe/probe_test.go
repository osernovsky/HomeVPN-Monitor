package probe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/privateinput"
	"github.com/osernovsky/HomeVPN-Monitor/internal/testnet"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

const syntheticID = "00000000-0000-4000-8000-000000000003"

func TestClientConfig(t *testing.T) {
	dir := t.TempDir()
	source := writeFixture(t, dir, "node.txt", syntheticLink(12345, "type=tcp")+"\n", 0o600)
	uri, err := privateinput.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	outbound, err := vless.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	proxy := socksProxy{port: 23456, password: "synthetic-socks-password"}
	path, err := writeClientConfig(dir, outbound, proxy)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("temporary client config must have mode 0600")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Inbounds []struct {
			Listen   string `json:"listen"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			Settings struct {
				Auth string `json:"auth"`
				UDP  bool   `json:"udp"`
			} `json:"settings"`
		} `json:"inbounds"`
		Outbounds []vless.Outbound `json:"outbounds"`
		Routing   json.RawMessage  `json:"routing"`
	}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Routing) != 0 || len(config.Outbounds) != 1 || config.Outbounds[0].Protocol != "vless" {
		t.Fatal("temporary config must contain one VLESS outbound without additional routes")
	}
	if len(config.Inbounds) != 1 {
		t.Fatal("expected exactly one generated inbound")
	}
	inbound := config.Inbounds[0]
	if inbound.Listen != loopback || inbound.Port != proxy.port || inbound.Protocol != "socks" ||
		inbound.Settings.Auth != "password" || inbound.Settings.UDP {
		t.Fatal("expected a password-protected SOCKS listener on TCP loopback")
	}

	if err := os.Chmod(source, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := privateinput.ReadFile(source); err == nil {
		t.Fatal("expected rejection of a URI file readable by other users")
	}
}

func TestXrayProbe(t *testing.T) {
	binary := os.Getenv("HOMEVPN_TEST_XRAY")
	if binary == "" {
		t.Skip("set HOMEVPN_TEST_XRAY to the installed Xray executable")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	port := startSyntheticServer(t, binary, "raw", "")

	t.Run("success", func(t *testing.T) {
		opts := syntheticOptions(t, binary, port, "raw", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		result := runSyntheticProbe(t.Context(), opts)
		assertResult(t, result, "")
		assertCleanup(t)
	})

	t.Run("http error", func(t *testing.T) {
		opts := syntheticOptions(t, binary, port, "raw", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		})
		assertResult(t, runSyntheticProbe(t.Context(), opts), "http_status")
		assertCleanup(t)
	})

	t.Run("timeout", func(t *testing.T) {
		requested := make(chan struct{}, 1)
		opts := syntheticOptions(t, binary, port, "raw", waitForCancellation(requested))
		opts.timeout = 3 * time.Second
		assertResult(t, runSyntheticProbe(t.Context(), opts), "timeout")
		select {
		case <-requested:
		default:
			t.Fatal("probe timed out before reaching the TLS handler")
		}
		assertCleanup(t)
	})

	t.Run("cancelled", func(t *testing.T) {
		requested := make(chan struct{}, 1)
		opts := syntheticOptions(t, binary, port, "raw", waitForCancellation(requested))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan Result, 1)
		go func() { result <- runSyntheticProbe(ctx, opts) }()
		select {
		case <-requested:
			cancel()
		case result := <-result:
			t.Fatalf("probe ended before cancellation: %+v", result)
		case <-time.After(5 * time.Second):
			t.Fatal("probe did not reach the TLS handler")
		}
		select {
		case result := <-result:
			assertResult(t, result, "cancelled")
		case <-time.After(2 * time.Second):
			t.Fatal("probe did not stop after cancellation")
		}
		assertCleanup(t)
	})

	t.Run("xray startup failure", func(t *testing.T) {
		opts := syntheticOptions(t, binary, port, "synthetic-invalid-transport", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		assertResult(t, runSyntheticProbe(t.Context(), opts), "xray_start")
		assertCleanup(t)
	})

	t.Run("unexpected process exit after SOCKS readiness", func(t *testing.T) {
		requested := make(chan struct{}, 1)
		opts := syntheticOptions(t, binary, port, "raw", waitForCancellation(requested))
		result := make(chan Result, 1)
		go func() { result <- runSyntheticProbe(t.Context(), opts) }()
		select {
		case <-requested:
			if err := syscall.Kill(fixturePID(t), syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("probe did not reach the TLS handler")
		}
		select {
		case result := <-result:
			assertResult(t, result, XrayStart)
		case <-time.After(2 * time.Second):
			t.Fatal("probe did not return after Xray exited")
		}
		assertCleanup(t)
	})

	t.Run("no direct fallback", func(t *testing.T) {
		closedPort, err := freeLoopbackPort()
		if err != nil {
			t.Fatal(err)
		}
		var hits atomic.Int32
		opts := syntheticOptions(t, binary, closedPort, "raw", func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		})
		assertResult(t, runSyntheticProbe(t.Context(), opts), "https_request")
		if got := hits.Load(); got != 0 {
			t.Fatalf("target received %d direct requests with the VLESS endpoint unavailable", got)
		}
		assertCleanup(t)
	})

	t.Run("private WebSocket without transport security", func(t *testing.T) {
		port := startSyntheticServer(t, binary, "ws", "")
		opts := syntheticOptions(t, binary, port, "ws", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		assertResult(t, runSyntheticProbe(t.Context(), opts), OK)
		assertCleanup(t)
	})

	t.Run("YouTube redirects stay inside the tunnel", func(t *testing.T) {
		testYouTubeRedirects(t, binary)
	})

	t.Run("inherited Xray configuration is ignored", func(t *testing.T) {
		badDir := t.TempDir()
		writeFixture(t, badDir, "invalid.json", "synthetic-not-json", 0o600)
		t.Setenv("XRAY_LOCATION_CONFDIR", badDir)
		t.Setenv("xray.location.confdir", badDir)
		if code := (Engine{Binary: binary}).Health(t.Context()); code != OK {
			t.Fatalf("the known config failed with inherited Xray configuration: %v", code)
		}
	})
}

func testYouTubeRedirects(t *testing.T, binary string) {
	var requests atomic.Int32
	handler := func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.Referer() != "" {
			t.Error("the test received a non-GET request or a Referer")
		}
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Location", "https://www.youtube.com/done")
			w.WriteHeader(http.StatusMovedPermanently)
			w.(http.Flusher).Flush()
			<-r.Context().Done() // A redirect must not wait for the first body.
		case "/done":
			if r.Host != "www.youtube.com" {
				t.Error("redirect did not reach the canonical HTTPS host")
			}
			w.WriteHeader(http.StatusNoContent)
		case "/plain":
			http.Redirect(w, r, "http://www.youtube.com/done", http.StatusFound)
		case "/other":
			http.Redirect(w, r, "https://other.example.invalid/done", http.StatusFound)
		case "/port":
			http.Redirect(w, r, "https://www.youtube.com:444/done", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/slow":
			http.Redirect(w, r, "https://www.youtube.com/hang", http.StatusFound)
		case "/hang":
			<-r.Context().Done()
		default:
			t.Error("unexpected path")
		}
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(handler))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{youtubeCertificate(t)}}
	server.StartTLS()
	t.Cleanup(server.Close)
	port := startSyntheticServer(t, binary, "raw", server.Listener.Addr().String())

	for _, test := range []struct {
		path     string
		wantCode Code
		hits     int32
	}{
		{"/ok", OK, 2},
		{"/plain", HTTPStatus, 1},
		{"/other", HTTPStatus, 1},
		{"/port", HTTPStatus, 1},
		{"/loop", HTTPStatus, 3},
		{"/slow", Timeout, 2},
	} {
		t.Run(test.path[1:], func(t *testing.T) {
			before := requests.Load()
			opts := syntheticOptionsForServer(t, binary, port, "raw", server)
			var err error
			opts.target, err = url.Parse("https://youtube.com" + test.path)
			if err != nil {
				t.Fatal(err)
			}
			opts.redirect = true
			if test.wantCode == Timeout {
				opts.timeout = time.Second
			}
			assertResult(t, runSyntheticProbe(t.Context(), opts), test.wantCode)
			if requests.Load()-before != test.hits {
				t.Fatalf("expected %d requests inside the tunnel", test.hits)
			}
			assertCleanup(t)
		})
	}
}

func youtubeCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"youtube.com", "www.youtube.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}
}

func startSyntheticServer(t *testing.T, binary, network, redirect string) int {
	t.Helper()
	return startSyntheticTransport(t, binary, map[string]any{"network": network, "security": "none"}, redirect)
}

func startSyntheticTransport(t *testing.T, binary string, stream map[string]any, redirect string) int {
	t.Helper()
	port, err := freeLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	streamJSON, err := json.Marshal(stream)
	if err != nil {
		t.Fatal(err)
	}
	// The VLESS server's final outbound may reach only the loopback fixtures.
	config := fmt.Sprintf(`{
		"log":{"loglevel":"none","access":"none","error":"none"},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
			"settings":{"decryption":"none","clients":[{"id":%q}]},
			"streamSettings":%s}],
		"outbounds":[{"protocol":"freedom","settings":{"redirect":%q,"finalRules":[
			{"action":"allow","network":"tcp","ip":["127.0.0.1/32"]},
			{"action":"block"}
		]}}]
	}`, port, syntheticID, streamJSON, redirect)
	path := writeFixture(t, t.TempDir(), "server.json", config, 0o600)
	process, code := startXray(t.Context(), binary, path)
	if code != OK {
		t.Fatal(code)
	}
	t.Cleanup(process.stop)
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-process.done:
			t.Fatal("synthetic Xray server exited during startup")
		case <-timer.C:
			t.Fatal("synthetic Xray server did not listen")
		case <-ticker.C:
			conn, err := net.DialTimeout("tcp4", net.JoinHostPort(loopback, strconv.Itoa(port)), 100*time.Millisecond)
			if err == nil {
				conn.Close()
				return port
			}
		}
	}
}

func syntheticLink(port int, query string) string {
	return fmt.Sprintf("vless://%s@127.0.0.1:%d?%s", syntheticID, port, query)
}

func syntheticOptions(t *testing.T, binary string, port int, network string, handler http.HandlerFunc) probeOptions {
	t.Helper()
	tlsServer := httptest.NewTLSServer(handler)
	t.Cleanup(tlsServer.Close)
	return syntheticOptionsForServer(t, binary, port, network, tlsServer)
}

func syntheticOptionsForServer(t *testing.T, binary string, port int, network string, tlsServer *httptest.Server) probeOptions {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(tlsServer.Certificate())
	target, err := url.Parse(tlsServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	t.Setenv("TMPDIR", base)
	t.Setenv("HOMEVPN_TEST_XRAY_BINARY", binary)
	t.Setenv("HOMEVPN_TEST_XRAY_PID_FILE", filepath.Join(base, "xray.pid"))
	wrapper := writeFixture(t, base, "xray-wrapper", `#!/bin/sh
printf '%s\n' "$$" > "$HOMEVPN_TEST_XRAY_PID_FILE"
exec "$HOMEVPN_TEST_XRAY_BINARY" "$@"
`, 0o700)
	outbound, err := vless.Parse(syntheticLink(port, "type=tcp"))
	if err != nil {
		t.Fatal(err)
	}
	outbound.StreamSettings["network"] = network
	return probeOptions{outbound: outbound, target: target, xray: wrapper, timeout: 8 * time.Second, roots: roots}
}

func waitForCancellation(requested chan<- struct{}) http.HandlerFunc {
	return func(_ http.ResponseWriter, request *http.Request) {
		requested <- struct{}{}
		<-request.Context().Done()
	}
}

type probeOptions struct {
	outbound vless.Outbound
	target   *url.URL
	xray     string
	timeout  time.Duration
	roots    *x509.CertPool
	redirect bool
}

func runSyntheticProbe(ctx context.Context, opts probeOptions) Result {
	checkCtx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()
	return (Engine{Binary: opts.xray, Roots: opts.roots, Policy: testnet.Policy()}).VPN(checkCtx, opts.outbound, opts.target, opts.redirect)
}

func assertResult(t *testing.T, result Result, category Code) {
	t.Helper()
	if result.Code != category || (category == OK && !result.Attempted) ||
		(category != OK && result.Latency != 0) {
		t.Fatalf("expected %q, got %+v", category, result)
	}
}

func assertCleanup(t *testing.T) {
	t.Helper()
	entries, err := filepath.Glob(filepath.Join(os.TempDir(), "homevpn-probe-*"))
	if err != nil || len(entries) != 0 {
		t.Fatal("temporary proxy directory was not removed")
	}
	if err := syscall.Kill(fixturePID(t), 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatal("synthetic Xray process was not reaped")
	}
}

func fixturePID(t *testing.T) int {
	t.Helper()
	data, err := os.ReadFile(os.Getenv("HOMEVPN_TEST_XRAY_PID_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(bytes.TrimSpace(data)))
	if err != nil || pid <= 0 {
		t.Fatal("invalid synthetic Xray PID")
	}
	return pid
}

func writeFixture(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return path
}
