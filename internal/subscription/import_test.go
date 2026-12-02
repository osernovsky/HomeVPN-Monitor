package subscription

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/outbound"
	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/testnet"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

func trustedImporter(server *httptest.Server, timeout time.Duration, limit int64) *Importer {
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return newImporter(roots, timeout, limit).WithAddressPolicy(testnet.Policy()).WithCompatibility(compatibilityFixture{}.resolve)
}

type compatibilityFixture struct {
	health probe.Code
	check  func(context.Context, vless.Outbound) probe.Code
	verify func(context.Context) error
}

func (e compatibilityFixture) Health(context.Context) probe.Code { return e.health }

func (e compatibilityFixture) Validate(ctx context.Context, out vless.Outbound) probe.Code {
	if e.check != nil {
		return e.check(ctx, out)
	}
	return probe.OK
}

func (e compatibilityFixture) resolve(context.Context) (Compatibility, error) {
	return Compatibility{Engine: e, Verify: e.verify}, nil
}

func TestRefreshReconcilesWithoutMutatingPrevious(t *testing.T) {
	a := link("a.example.invalid", "security=tls&type=ws", "A")
	b := link("b.example.invalid", "security=tls", "B")
	renamed := link("B.example.invalid", "type=raw&security=tls", "Renamed")
	c := link("c.example.invalid", "security=tls", "C")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/first":
			fmt.Fprintln(w, a+"\n"+b)
		case "/second":
			fmt.Fprintln(w, renamed+"\n"+c)
		case "/return":
			fmt.Fprintln(w, a+"\n"+renamed+"\n"+c)
		case "/broken":
			fmt.Fprintln(w, a+"\nvless://damaged")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	importer := trustedImporter(server, time.Second, maxBodyBytes)

	first, err := importer.Refresh(t.Context(), server.URL+"/first", Snapshot{})
	if err != nil || first.Report.Changes != (ChangeCounts{New: 2}) {
		t.Fatalf("initial refresh failed: %v, %v", err, first)
	}
	aID, bID := first.Snapshot.Nodes[0].ID, first.Snapshot.Nodes[1].ID
	second, err := importer.Refresh(t.Context(), server.URL+"/second", first.Snapshot)
	if err != nil || second.Report.Changes != (ChangeCounts{New: 1, Existing: 1, Disappeared: 1}) {
		t.Fatalf("second refresh failed: %v, %v", err, second)
	}
	if len(second.Snapshot.Nodes) != 3 || !reflect.DeepEqual(second.Plan.Existing, []string{bID}) ||
		!reflect.DeepEqual(second.Plan.Disappeared, []string{aID}) ||
		second.Snapshot.Nodes[0].Name != "Renamed" || second.Snapshot.Nodes[2].Active ||
		!first.Snapshot.Nodes[0].Active || first.Snapshot.Nodes[1].Name != "B" {
		t.Fatal("rename, disappearance or previous snapshot handling is incorrect")
	}

	failed, err := importer.Refresh(t.Context(), server.URL+"/broken", second.Snapshot)
	if !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(failed.Snapshot, second.Snapshot) ||
		failed.Report.Invalid != 1 || failed.Report.Supported != 1 || !reflect.DeepEqual(failed.Plan, Plan{}) {
		t.Fatalf("partial refresh changed snapshot or plan: %v, %v", err, failed)
	}
	returned, err := importer.Refresh(t.Context(), server.URL+"/return", second.Snapshot)
	if err != nil || returned.Report.Changes != (ChangeCounts{Existing: 2, Returned: 1}) ||
		!reflect.DeepEqual(returned.Plan.Returned, []string{aID}) ||
		returned.Snapshot.Nodes[0].ID != aID || !returned.Snapshot.Nodes[0].Active || second.Snapshot.Nodes[2].Active {
		t.Fatalf("return did not restore the original identity: %v, %v", err, returned)
	}
}

func TestDownloadFailuresPreserveSnapshot(t *testing.T) {
	previous := Snapshot{Nodes: []Node{{ID: "test-previous", Active: true, Security: "tls"}}}
	for _, test := range []struct {
		name    string
		handler http.HandlerFunc
		want    Error
	}{
		{"HTTP error", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "synthetic-private-response", http.StatusUnauthorized)
		}, ErrHTTP},
		{"declared oversize", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "129")
			io.WriteString(w, strings.Repeat("x", 129))
		}, ErrTooLarge},
		{"streamed oversize", func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			io.WriteString(w, strings.Repeat("x", 129))
		}, ErrTooLarge},
		{"truncated transfer", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "128")
			io.WriteString(w, "short body")
		}, ErrNetwork},
		{"timeout", func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}, ErrTimeout},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(test.handler)
			t.Cleanup(server.Close)
			timeout := time.Second
			if test.want == ErrTimeout {
				timeout = 100 * time.Millisecond
			}
			result, err := trustedImporter(server, timeout, 128).Refresh(t.Context(), server.URL+"/synthetic-private-token", previous)
			if !errors.Is(err, test.want) || !reflect.DeepEqual(result.Snapshot, previous) || !reflect.DeepEqual(result.Plan, Plan{}) {
				t.Fatalf("expected %v and retained snapshot: %v, %v", test.want, err, result)
			}
			if strings.Contains(fmt.Sprint(err), "synthetic-private") {
				t.Fatal("error leaked a private marker")
			}
		})
	}
}

func TestTLSAndCancellation(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	importer := NewImporter().WithAddressPolicy(testnet.Policy())
	if _, err := importer.Refresh(t.Context(), server.URL+"/synthetic-private-token", Snapshot{}); !errors.Is(err, ErrTLS) {
		t.Fatalf("untrusted TLS was not classified correctly: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := importer.Refresh(ctx, server.URL, Snapshot{}); !errors.Is(err, ErrCancelled) {
		t.Fatalf("cancelled request returned: %v", err)
	}
	for _, source := range []string{
		"http://example.invalid/token", "https://fixture:password@example.invalid",
		"https://example.invalid#token", "https://%zz",
	} {
		if _, err := importer.Refresh(t.Context(), source, Snapshot{}); !errors.Is(err, ErrURL) {
			t.Fatalf("invalid subscription URL was not rejected: %v", err)
		}
	}
}

func TestRedirectsRemainOnHTTPSOrigin(t *testing.T) {
	var forbiddenRequests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forbiddenRequests.Add(1)
	}))
	t.Cleanup(plain.Close)
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forbiddenRequests.Add(1)
	}))
	t.Cleanup(other.Close)
	var refererReceived atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/list", http.StatusFound)
		case "/list":
			refererReceived.Store(r.Header.Get("Referer") != "")
			fmt.Fprintln(w, link("node.example.invalid", "security=tls", "Demo"))
		case "/downgrade":
			http.Redirect(w, r, plain.URL, http.StatusFound)
		case "/other-origin":
			http.Redirect(w, r, other.URL, http.StatusFound)
		default:
			index, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/loop/"))
			http.Redirect(w, r, "/loop/"+strconv.Itoa(index+1), http.StatusFound)
		}
	}))
	t.Cleanup(server.Close)
	importer := trustedImporter(server, time.Second, maxBodyBytes)
	if result, err := importer.Refresh(t.Context(), server.URL+"/start?token=fixture", Snapshot{}); err != nil || result.Report.Supported != 1 {
		t.Fatalf("same-origin redirect failed: %v, %+v", err, result.Report)
	}
	if refererReceived.Load() {
		t.Fatal("redirect sent a Referer")
	}
	for _, path := range []string{"/downgrade", "/other-origin", "/loop/0"} {
		if _, err := importer.Refresh(t.Context(), server.URL+path, Snapshot{}); !errors.Is(err, ErrRedirect) {
			t.Fatalf("redirect was not rejected: %v", err)
		}
	}
	if forbiddenRequests.Load() != 0 {
		t.Fatal("redirect reached a forbidden origin")
	}
}

func TestReportAndErrorsAreRedacted(t *testing.T) {
	node := link("private-node.example.invalid", "security=tls", "Private%20Display%20Name")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/error" {
			http.Error(w, node, http.StatusBadGateway)
			return
		}
		fmt.Fprintln(w, node)
	}))
	t.Cleanup(server.Close)
	importer := trustedImporter(server, time.Second, maxBodyBytes)
	result, err := importer.Refresh(t.Context(), server.URL+"/list?token=synthetic-private-token", Snapshot{})
	if err != nil || len(result.Snapshot.Nodes) != 1 {
		t.Fatalf("refresh failed: %v", err)
	}
	_, failure := importer.Refresh(t.Context(), server.URL+"/error?token=synthetic-private-token", result.Snapshot)
	if failure != ErrHTTP {
		t.Fatalf("unexpected error: %v", failure)
	}
	output, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	text := string(output) + fmt.Sprintf("%+v %#v %+v %#v %v", result, result, result.Snapshot, result.Snapshot, failure)
	for _, secret := range []string{syntheticID, "private-node.example.invalid", "Private Display Name",
		"Private%20Display", "synthetic-private-token", result.Snapshot.Nodes[0].ID} {
		if strings.Contains(text, secret) {
			t.Fatal("diagnostics leaked private subscription data")
		}
	}
}

func TestPolicyFailurePreservesSubscription(t *testing.T) {
	previous := Snapshot{Nodes: []Node{{ID: "previous", URI: "synthetic-previous"}}}
	var downloads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		downloads.Add(1)
		fmt.Fprintln(w, link("192.0.2.8", "type=raw&security=tls", "allowed-fixture"),
			"\n"+link("10.0.0.1", "type=raw&security=tls", "blocked-fixture"))
	}))
	defer server.Close()
	for _, spec := range []struct {
		importer *Importer
		want     int32
	}{
		{NewImporter(), 0},
		{trustedImporter(server, time.Second, maxBodyBytes), 1},
	} {
		result, err := spec.importer.Refresh(t.Context(), server.URL, previous)
		if !errors.Is(err, ErrAddressBlocked) || len(result.Snapshot.Nodes) != 1 ||
			result.Snapshot.Nodes[0].ID != "previous" || result.Report.Committed || downloads.Load() != spec.want {
			t.Fatalf("policy did not preserve the previous subscription: %v", err)
		}
	}
}

func TestRedirectChecksNewResolutionBeforeConnecting(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/start" {
			t.Error("redirect reached HTTPS after DNS became unsafe")
		}
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	t.Cleanup(server.Close)
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	endpoint.Host = net.JoinHostPort("example.com", endpoint.Port())
	endpoint.Path = "/start"
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	loopback := netip.MustParseAddr("127.0.0.1")
	var lookups atomic.Int32
	policy := outbound.Policy{
		Allow: func(address netip.Addr) bool { return address == loopback },
		Resolver: subscriptionLookup(func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if host != "example.com" {
				return nil, errors.New("unexpected fixture name")
			}
			if lookups.Add(1) == 1 {
				return []netip.Addr{loopback}, nil
			}
			return []netip.Addr{netip.MustParseAddr("fd12::1")}, nil
		}),
	}
	_, err = NewImporterWithRoots(roots).WithAddressPolicy(policy).Refresh(t.Context(), endpoint.String(), Snapshot{})
	if !errors.Is(err, ErrAddressBlocked) || lookups.Load() != 2 || hits.Load() != 1 {
		t.Fatalf("redirect was not checked against the new answer: %v (%d lookups, %d requests)", err, lookups.Load(), hits.Load())
	}
}

type subscriptionLookup func(context.Context, string, string) ([]netip.Addr, error)

func (lookup subscriptionLookup) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return lookup(ctx, network, host)
}
