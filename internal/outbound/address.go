// Package outbound controls direct connections initiated by HomeVPN Monitor.
package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
)

var (
	ErrBlocked    = errors.New("address_blocked")
	ErrUnresolved = errors.New("address_unresolved")
)

// Resolver returns addresses for the complete answer, after following CNAMEs.
type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

// Policy's zero value uses the system resolver and the public-address policy.
// Tests can supply an isolated resolver and address set explicitly.
type Policy struct {
	Resolver Resolver
	Allow    func(netip.Addr) bool
}

var denied = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3ffe::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var systemResolver = &net.Resolver{PreferGo: true, StrictErrors: true}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

// Public reports whether the address is ordinary public unicast. The policy
// rejects special-purpose allocations even when IANA marks some reachable.
func Public(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.Zone() != "" ||
		(address.Is6() && !globalIPv6.Contains(address)) {
		return false
	}
	for _, prefix := range denied {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func (p Policy) permits(address netip.Addr) bool {
	if !address.IsValid() || address.Zone() != "" {
		return false
	}
	if p.Allow != nil {
		return p.Allow(address.Unmap())
	}
	return Public(address)
}

// Resolve approves the entire answer before a caller can use any member.
func (p Policy) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ctx.Err() == context.Canceled {
		return nil, context.Canceled
	}
	if address, err := netip.ParseAddr(host); err == nil {
		if !p.permits(address) {
			return nil, ErrBlocked
		}
		return []netip.Addr{address.Unmap()}, nil
	}
	resolver := p.Resolver
	if resolver == nil {
		resolver = systemResolver
	}
	addresses, err := resolver.LookupNetIP(ctx, "ip", host)
	if ctx.Err() == context.Canceled || errors.Is(err, context.Canceled) {
		return nil, context.Canceled
	}
	if err != nil || ctx.Err() != nil || len(addresses) == 0 {
		return nil, ErrUnresolved
	}
	for _, address := range addresses {
		if !p.permits(address) {
			return nil, ErrBlocked
		}
	}
	approved := make([]netip.Addr, 0, len(addresses))
	seen := make(map[netip.Addr]bool, len(addresses))
	for _, address := range addresses {
		address = address.Unmap()
		if !seen[address] {
			approved = append(approved, address)
			seen[address] = true
		}
	}
	return approved, nil
}

// DialContext resolves anew, dials numeric addresses only and verifies the
// connected peer. The caller retains the original URL and TLS hostname.
func (p Policy) DialContext(ctx context.Context, network, endpoint string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, ErrBlocked
	}
	addresses, err := p.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{}
	var last error = ErrUnresolved
	for _, address := range addresses {
		if (network == "tcp4" && !address.Is4()) || (network == "tcp6" && !address.Is6()) {
			continue
		}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(address.String(), port))
		if err != nil {
			last = err
			continue
		}
		peer, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || peer.AddrPort().Addr().Unmap() != address || !p.permits(peer.AddrPort().Addr()) {
			conn.Close()
			return nil, ErrBlocked
		}
		return conn, nil
	}
	return nil, last
}

// RemoteTarget rejects private literals and local-only names in a request
// forwarded through a VPN. The remote provider resolves other domain names.
func (p Policy) RemoteTarget(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return p.permits(address)
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	return strings.Contains(name, ".") && !strings.HasSuffix(name, ".localhost") &&
		!strings.HasSuffix(name, ".local") && !strings.HasSuffix(name, ".internal") &&
		name != "home.arpa" && !strings.HasSuffix(name, ".home.arpa")
}
