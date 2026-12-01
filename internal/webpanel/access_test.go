package webpanel

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const proxyOrigin = "https://panel.example.invalid"

func TestProxyAccessRequiresCompleteExplicitConfiguration(t *testing.T) {
	for _, spec := range []struct {
		listen, origin string
		peers          []string
		want           error
	}{
		{"192.0.2.33:8080", proxyOrigin, []string{"192.0.2.2", "2001:db8:40::/64"}, nil},
		{"[::1]:8080", "https://[::1]:8443", []string{"::1"}, nil},
		{"localhost:8080", proxyOrigin, []string{"127.0.0.1/32"}, nil},
		{"0.0.0.0:8080", proxyOrigin, []string{"192.0.2.2"}, ErrListenAddress},
		{"[::]:8080", proxyOrigin, []string{"192.0.2.2"}, ErrListenAddress},
		{"192.0.2.33:8080", "", nil, ErrListenAddress},
		{"127.0.0.1:8080", proxyOrigin, nil, ErrProxyConfig},
		{"127.0.0.1:8080", "", []string{"192.0.2.2"}, ErrProxyConfig},
	} {
		if _, _, err := ConfigureAccess(spec.listen, spec.origin, spec.peers); err != spec.want {
			t.Errorf("ConfigureAccess(%q, %q, %q) = %v, want %v", spec.listen, spec.origin, spec.peers, err, spec.want)
		}
	}
	for _, origin := range []string{
		"http://panel.example.invalid", "https://", "https:panel.example.invalid", "https://*.example.invalid",
		"https://ops@panel.example.invalid", "https://panel.example.invalid/subpath", "https://panel.example.invalid/%2f",
		"https://panel.example.invalid?", "https://panel.example.invalid#", "https://panel.example.invalid:0",
		"https://panel.example.invalid:65536", "https://panel.example.invalid:", "https://[panel.example.invalid]",
		"https://2001:db8::1", "https://[fe80::1%25eth0]",
	} {
		if _, _, err := ConfigureAccess(DefaultListen, origin, []string{"192.0.2.2"}); err != ErrProxyConfig {
			t.Errorf("unsafe or malformed origin %q returned %v", origin, err)
		}
	}
	for _, proxy := range []string{"", "proxy.example.invalid", "192.0.2.2:8080", "0.0.0.0", "0.0.0.0/0", "::/0", "192.0.2.3/24", "ff01::1", "fe80::1%eth0"} {
		if _, _, err := ConfigureAccess(DefaultListen, proxyOrigin, []string{proxy}); err != ErrProxyConfig {
			t.Errorf("unsafe or malformed proxy %q returned %v", proxy, err)
		}
	}
}

func TestProxyAccessUsesSocketHostAndOriginWithoutForwardedHeaders(t *testing.T) {
	_, policy, err := ConfigureAccess(DefaultListen, "https://Panel.EXAMPLE.invalid:443/", []string{"192.0.2.7", "2001:db8:40::/64"})
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct {
		peer, host, origin, site string
		allowed                  bool
	}{
		{"192.0.2.7:1234", "panel.example.invalid", proxyOrigin, "same-origin", true},
		{"[::ffff:192.0.2.7]:1234", "PANEL.EXAMPLE.INVALID:443", proxyOrigin, "", true},
		{"[2001:db8:40::7]:1234", "panel.example.invalid", "", "none", true},
		{"192.0.2.8:1234", "panel.example.invalid", proxyOrigin, "same-origin", false},
		{"[2001:db8:41::7]:1234", "panel.example.invalid", proxyOrigin, "", false},
		{"[2001:db8:40::7%eth0]:1234", "panel.example.invalid", proxyOrigin, "", false},
		{"192.0.2.7", "panel.example.invalid", proxyOrigin, "", false},
		{"192.0.2.7:1234", "127.0.0.1:8080", proxyOrigin, "", false},
		{"192.0.2.7:1234", "panel.example.invalid:8443", proxyOrigin, "", false},
		{"192.0.2.7:1234", "panel.example.invalid.invalid", proxyOrigin, "", false},
		{"192.0.2.7:1234", "panel.example.invalid", "http://panel.example.invalid", "", false},
		{"192.0.2.7:1234", "panel.example.invalid", "https://foreign.example.invalid", "same-site", false},
		{"192.0.2.7:1234", "panel.example.invalid", proxyOrigin, "cross-site", false},
	} {
		r := httptest.NewRequest(http.MethodGet, "/api/snapshot", nil)
		r.RemoteAddr, r.Host = spec.peer, spec.host
		r.Header.Set("Forwarded", "for=192.0.2.7;host=panel.example.invalid;proto=https")
		r.Header.Set("X-Forwarded-For", "192.0.2.7")
		r.Header.Set("X-Forwarded-Host", "panel.example.invalid")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Real-IP", "192.0.2.7")
		if spec.origin != "" {
			r.Header.Set("Origin", spec.origin)
		}
		if spec.site != "" {
			r.Header.Set("Sec-Fetch-Site", spec.site)
		}
		if allowed := policy.allows(r); allowed != spec.allowed {
			t.Errorf("peer %q host %q origin %q site %q allowed = %v", spec.peer, spec.host, spec.origin, spec.site, allowed)
		}
	}
	_, customPort, err := ConfigureAccess(DefaultListen, proxyOrigin+":8443", []string{"192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host, r.RemoteAddr = "panel.example.invalid:8443", "192.0.2.7:1234"
	r.Header.Set("Origin", proxyOrigin+":8443")
	if !customPort.allows(r) {
		t.Fatal("an exact nondefault HTTPS origin was rejected")
	}
	r.Host += ":443"
	if customPort.allows(r) {
		t.Fatal("an invalid extra port matched the configured host")
	}
}
