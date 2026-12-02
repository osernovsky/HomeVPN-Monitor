// Package testnet provides an explicit address policy for local test fixtures.
package testnet

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/osernovsky/HomeVPN-Monitor/internal/outbound"
)

type resolver struct{}

func (resolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if strings.HasSuffix(host, ".invalid") || strings.HasSuffix(host, ".test") {
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

func Policy() outbound.Policy {
	return outbound.Policy{
		Resolver: resolver{},
		Allow: func(address netip.Addr) bool {
			return address.IsLoopback() || outbound.Public(address) ||
				netip.MustParsePrefix("192.0.2.0/24").Contains(address) ||
				netip.MustParsePrefix("198.51.100.0/24").Contains(address) ||
				netip.MustParsePrefix("203.0.113.0/24").Contains(address)
		},
	}
}
