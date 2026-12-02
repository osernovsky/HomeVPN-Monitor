package probe

import (
	"context"
	"crypto/x509"
	"github.com/osernovsky/HomeVPN-Monitor/internal/testnet"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func syntheticDirect(ctx context.Context, target *url.URL, roots *x509.CertPool) Result {
	transport := newTransport(roots)
	transport.DialContext = testnet.Policy().DialContext
	return checkHTTPS(ctx, transport, target, false)
}

func TestDirectHTTPSRequiresTrustedCertificateAnd2xx(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	if newTransport(nil).Proxy != nil {
		t.Fatal("direct transport must ignore environment proxies")
	}
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodGet {
			t.Error("expected GET")
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	assertResult(t, syntheticDirect(t.Context(), target, nil), TLS)
	if hits.Load() != 0 {
		t.Fatal("an untrusted TLS connection sent a request")
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	assertResult(t, syntheticDirect(t.Context(), target, roots), OK)
	target.Path = "/redirect"
	assertResult(t, syntheticDirect(t.Context(), target, roots), HTTPStatus)
	if hits.Load() != 2 {
		t.Fatal("the direct control should make one request without following redirects")
	}
}

func TestMissingEngineReportsFixedCategory(t *testing.T) {
	engine := Engine{Binary: filepath.Join(t.TempDir(), "synthetic-missing-xray")}
	if code := engine.Health(t.Context()); code != XrayMissing {
		t.Fatalf("expected missing executable, got %s", code)
	}
}

func TestDirectBlocksLocalDestinationBeforeTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("утечка запроса к локальной цели")
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	assertResult(t, Direct(t.Context(), target, roots), AddressBlocked)
}
