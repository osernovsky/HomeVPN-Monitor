package webpanel

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	ErrListenAddress = errors.New("invalid_listen_address")
	ErrProxyConfig   = errors.New("invalid_proxy_configuration")
	dnsLabel         = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// AccessPolicy binds the browser's Host and Origin to the configured site and
// limits requests to the immediate TCP peers. Its zero value is local mode.
type AccessPolicy struct {
	origin      string
	host        string
	defaultPort string
	peers       []netip.Prefix
}

// ConfigureAccess validates the entire policy before the command opens a socket.
func ConfigureAccess(listen, origin string, trusted []string) (string, AccessPolicy, error) {
	host, port, err := net.SplitHostPort(listen)
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip, ipErr := netip.ParseAddr(host)
	if err != nil || ipErr != nil || !usableIP(ip) || !validPort(port) {
		return "", AccessPolicy{}, ErrListenAddress
	}
	ip = ip.Unmap()
	address := net.JoinHostPort(ip.String(), port)
	if origin == "" && len(trusted) == 0 {
		if !ip.IsLoopback() {
			return "", AccessPolicy{}, ErrListenAddress
		}
		return address, AccessPolicy{}, nil
	}

	authority := publicAuthority(origin)
	if authority == "" || len(trusted) == 0 {
		return "", AccessPolicy{}, ErrProxyConfig
	}
	policy := AccessPolicy{origin: "https://" + authority, host: authority}
	if _, _, err := net.SplitHostPort(authority); err != nil {
		policy.defaultPort = authority + ":443"
	}
	for _, entry := range trusted {
		prefix, err := trustedPrefix(entry)
		if err != nil {
			return "", AccessPolicy{}, err
		}
		policy.peers = append(policy.peers, prefix)
	}
	return address, policy, nil
}

func publicAuthority(origin string) string {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Opaque != "" ||
		u.ForceQuery || u.RawQuery != "" || strings.Contains(origin, "#") || u.RawPath != "" || (u.Path != "" && u.Path != "/") ||
		strings.HasSuffix(u.Host, ":") {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil {
		if !usableIP(ip) || ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return ""
		}
		if ip.Is6() {
			host = "[" + ip.String() + "]"
		}
	} else {
		if len(host) > 253 || strings.HasPrefix(u.Host, "[") {
			return ""
		}
		for label := range strings.SplitSeq(host, ".") {
			if !dnsLabel.MatchString(label) {
				return ""
			}
		}
	}
	if port := u.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return ""
		}
		if number != 443 {
			host += ":" + strconv.FormatUint(number, 10)
		}
	}
	return host
}

func trustedPrefix(entry string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(entry); err == nil && usableIP(ip) {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(entry)
	if err != nil || prefix.Bits() == 0 || !usableIP(prefix.Addr()) || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
		return netip.Prefix{}, ErrProxyConfig
	}
	return prefix, nil
}

func usableIP(ip netip.Addr) bool {
	return ip.Zone() == "" && (ip.Unmap().IsLoopback() || ip.Unmap().IsGlobalUnicast())
}

func validPort(port string) bool {
	_, err := strconv.ParseUint(port, 10, 16)
	return err == nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.Zone() == "" && address.Unmap().IsLoopback()
}

func localHost(hostPort string) bool {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	} else if !validPort(port) {
		return false
	}
	// This also rejects DNS rebinding to the loopback listener.
	return loopbackHost(host)
}

func (a AccessPolicy) allows(r *http.Request) bool {
	site := r.Header.Values("Sec-Fetch-Site")
	if len(site) > 1 || (len(site) == 1 && strings.EqualFold(site[0], "cross-site")) {
		return false
	}
	expectedOrigin := a.origin
	if expectedOrigin == "" {
		if !localHost(r.Host) {
			return false
		}
		expectedOrigin = "http://" + r.Host
	} else {
		// For HTTPS on its default port, both spellings of the Host are equivalent.
		if !strings.EqualFold(r.Host, a.host) && (a.defaultPort == "" || !strings.EqualFold(r.Host, a.defaultPort)) {
			return false
		}
		// Go supplies RemoteAddr from the socket. Forwarded and X-Forwarded-*
		// have no role in the decision, even for an allowlisted proxy.
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !usableIP(peer.Addr()) || !slices.ContainsFunc(a.peers, func(p netip.Prefix) bool {
			return p.Contains(peer.Addr().Unmap())
		}) {
			return false
		}
	}
	origins := r.Header.Values("Origin")
	return len(origins) == 0 || (len(origins) == 1 && strings.EqualFold(origins[0], expectedOrigin))
}
