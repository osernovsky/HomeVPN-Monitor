package probe

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/outbound"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

type pinnedResolver func(context.Context, string, string) ([]netip.Addr, error)

func (f pinnedResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func TestXrayPinnedTransports(t *testing.T) {
	binary := os.Getenv("HOMEVPN_TEST_XRAY")
	if binary == "" {
		t.Skip("set HOMEVPN_TEST_XRAY to the installed Xray executable")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	cert := youtubeCertificate(t)
	dir := t.TempDir()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certFile := writeFixture(t, dir, "fixture.pem", string(certPEM), 0o600)
	keyFile := writeFixture(t, dir, "fixture-key.pem", string(keyPEM), 0o600)
	tlsSettings := map[string]any{"certificates": []map[string]string{{"certificateFile": certFile, "keyFile": keyFile}}}

	decoy := httptest.NewUnstartedServer(http.NotFoundHandler())
	decoy.EnableHTTP2 = true
	decoy.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	decoy.StartTLS()
	t.Cleanup(decoy.Close)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const serverName = "www.youtube.com"
	const fixtureName = "node.example.invalid"
	const shortID = "0123abcd"
	reality := map[string]any{
		"target": decoy.Listener.Addr().String(), "serverNames": []string{serverName},
		"privateKey": base64.RawURLEncoding.EncodeToString(key.Bytes()), "shortIds": []string{shortID},
	}
	private := netip.MustParseAddr("10.0.0.1")
	fixture := netip.MustParseAddr(loopback)
	for _, spec := range []struct {
		name, query string
		stream      map[string]any
	}{
		{
			"RAW/Reality", "type=raw&security=reality&fp=chrome&sid=" + shortID +
				"&pbk=" + base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
			map[string]any{"network": "raw", "security": "reality", "realitySettings": reality},
		},
		{
			"gRPC/Reality", "type=grpc&security=reality&serviceName=probe&fp=chrome&sid=" + shortID +
				"&pbk=" + base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
			map[string]any{"network": "grpc", "security": "reality", "realitySettings": reality,
				"grpcSettings": map[string]string{"serviceName": "probe"}},
		},
		{
			"XHTTP/TLS", "type=xhttp&security=tls&path=%2Fprobe&mode=packet-up&alpn=h2",
			map[string]any{"network": "xhttp", "security": "tls", "tlsSettings": tlsSettings,
				"xhttpSettings": map[string]string{"path": "/probe", "mode": "packet-up", "host": serverName}},
		},
		{
			"gRPC/TLS", "type=grpc&security=tls&serviceName=probe&alpn=h2",
			map[string]any{"network": "grpc", "security": "tls", "tlsSettings": tlsSettings,
				"grpcSettings": map[string]string{"serviceName": "probe"}},
		},
		{
			"WebSocket/TLS", "type=ws&security=tls&path=%2Fprobe&alpn=http%2F1.1",
			map[string]any{"network": "ws", "security": "tls", "tlsSettings": tlsSettings,
				"wsSettings": map[string]string{"path": "/probe", "host": serverName}},
		},
	} {
		t.Run(spec.name, func(t *testing.T) {
			port := startSyntheticTransport(t, binary, spec.stream, "")
			var hits atomic.Int32
			target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(target.Close)
			endpoint, err := url.Parse(target.URL)
			if err != nil {
				t.Fatal(err)
			}
			uri := fmt.Sprintf("vless://%s@%s:%s?%s&sni=%s", syntheticID, fixtureName, strconv.Itoa(port), spec.query, serverName)
			node, err := vless.Parse(uri)
			if err != nil {
				t.Fatal(err)
			}
			if settings, ok := node.StreamSettings["tlsSettings"].(map[string]any); ok {
				settings["disableSystemRoot"] = true
				settings["certificates"] = []map[string]string{{"usage": "verify", "certificateFile": certFile}}
			}
			roots := x509.NewCertPool()
			roots.AddCert(target.Certificate())
			var lookups int
			engine := Engine{Binary: binary, Roots: roots, Policy: outbound.Policy{
				Allow: func(address netip.Addr) bool { return address == fixture },
				Resolver: pinnedResolver(func(_ context.Context, network, host string) ([]netip.Addr, error) {
					if network != "ip" || host != fixtureName {
						t.Fatalf("unexpected lookup of %s %s", network, host)
					}
					lookups++
					if lookups == 1 {
						return []netip.Addr{fixture}, nil
					}
					return []netip.Addr{fixture, private}, nil
				}),
			}}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			assertResult(t, engine.VPN(ctx, node, endpoint, false), OK)
			assertResult(t, engine.VPN(ctx, node, endpoint, false), AddressBlocked)
			if lookups != 2 || hits.Load() != 1 || node.Settings.Address != fixtureName {
				t.Fatalf("unexpected lookup, HTTPS request or change to the original node: %d / %d", lookups, hits.Load())
			}
			if spec.name == "gRPC/Reality" {
				inactiveIPv6 := netip.IPv6Loopback()
				engine.Policy.Allow = func(address netip.Addr) bool { return address == fixture || address == inactiveIPv6 }
				for _, order := range []struct {
					name      string
					addresses []netip.Addr
					wantOK    bool
				}{
					{"A_first", []netip.Addr{fixture, inactiveIPv6}, true},
					{"AAAA_first", []netip.Addr{inactiveIPv6, fixture}, false},
				} {
					t.Run(order.name, func(t *testing.T) {
						engine.Policy.Resolver = pinnedResolver(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
							return order.addresses, nil
						})
						ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
						defer cancel()
						result := engine.VPN(ctx, node, endpoint, false)
						t.Logf("Результат %q, HTTPS начат: %t", result.Code, result.Attempted)
						if !result.Attempted || (result.Code == OK) != order.wantOK {
							t.Fatal("Порядок A/AAAA дал неожиданный результат")
						}
					})
				}
			}
		})
	}
}

func TestPinOutboundRetainsLogicalNames(t *testing.T) {
	for _, spec := range []struct {
		query, transport, field, want string
	}{
		{"type=xhttp&security=none", "xhttpSettings", "host", "node.example.invalid"},
		{"type=xhttp&security=none&host=front.example.invalid", "xhttpSettings", "host", "front.example.invalid"},
		{"type=ws&security=none", "wsSettings", "host", "node.example.invalid"},
		{"type=grpc&security=none", "grpcSettings", "authority", "node.example.invalid"},
		{"type=grpc&security=none&authority=front.example.invalid", "grpcSettings", "authority", "front.example.invalid"},
		{"type=ws&security=tls", "tlsSettings", "serverName", "node.example.invalid"},
	} {
		t.Run(spec.query, func(t *testing.T) {
			node, err := vless.Parse("vless://" + syntheticID + "@node.example.invalid:443?" + spec.query)
			if err != nil {
				t.Fatal(err)
			}
			field := func(node vless.Outbound) any {
				switch settings := node.StreamSettings[spec.transport].(type) {
				case map[string]string:
					return settings[spec.field]
				case map[string]any:
					return settings[spec.field]
				default:
					t.Fatalf("missing transport %s", spec.transport)
					return nil
				}
			}
			before := field(node)
			pinned := pinOutbound(node, netip.MustParseAddr("2001:4860::1"))
			if pinned.Settings.Address != "2001:4860::1" || field(pinned) != spec.want ||
				field(node) != before || node.Settings.Address != "node.example.invalid" {
				t.Fatalf("logical name changed incorrectly: %v", field(pinned))
			}
		})
	}
}

func TestVPNOptionsPreventExtraDNSDestination(t *testing.T) {
	for _, spec := range []struct {
		ech  string
		want Code
	}{
		{"c3ludGhldGlj", OK},
		{"udp://192.0.2.1:53", AddressBlocked},
		{"example.invalid+https://192.0.2.1/dns", AddressBlocked},
		{"h2c://192.0.2.1/dns", AddressBlocked},
	} {
		node, err := vless.Parse("vless://" + syntheticID + "@8.8.8.8:443?security=tls&ech=" + url.QueryEscape(spec.ech))
		if err != nil {
			t.Fatal(err)
		}
		_, err = ResolveVPN(t.Context(), outbound.Policy{}, node)
		got := OK
		if err != nil {
			got = addressError(err)
		}
		if got != spec.want {
			t.Fatalf("unexpected policy decision for %q: %v", spec.ech, err)
		}
		if spec.want == AddressBlocked {
			engine := Engine{Binary: "/synthetic/nonexistent"}
			if code := engine.Validate(t.Context(), node); code != AddressBlocked {
				t.Fatalf("configuration check tried using Xray: %s", code)
			}
			assertResult(t, engine.VPN(t.Context(), node, nil, false), AddressBlocked)
		}
	}
}
