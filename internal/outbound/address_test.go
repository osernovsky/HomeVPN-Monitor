package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

type lookupFunc func(context.Context, string, string) ([]netip.Addr, error)

func (lookup lookupFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return lookup(ctx, network, host)
}

func TestPublicAddressClasses(t *testing.T) {
	for _, raw := range []string{"9.9.9.9", "8.8.8.8", "2606:4700::1111", "::ffff:9.9.9.9"} {
		if !Public(netip.MustParseAddr(raw)) {
			t.Errorf("public address rejected: %s", raw)
		}
	}
	for _, raw := range []string{
		"0.0.0.0", "127.0.0.1", "10.8.0.1", "172.16.0.1", "192.168.0.1", "100.64.0.1",
		"169.254.1.1", "224.1.2.3", "240.0.0.1", "255.255.255.255", "198.18.0.1",
		"192.0.0.9", "192.0.2.1", "198.51.100.1", "203.0.113.1", "::", "::1",
		"::ffff:10.1.2.3", "fc00::1", "fe80::1%test", "ff00::1", "2001:db8::1",
		"3fff::1", "2002:0808:0808::1", "64:ff9b::808:808",
	} {
		if Public(netip.MustParseAddr(raw)) {
			t.Errorf("special address accepted: %s", raw)
		}
	}
}

func TestDialResolvesOncePerConnectionAndRejectsChangedAnswer(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var lookups int
	policy := Policy{
		Allow: func(address netip.Addr) bool { return address == netip.MustParseAddr("127.0.0.1") },
		Resolver: lookupFunc(func(_ context.Context, network, host string) ([]netip.Addr, error) {
			if network != "ip" || host != "fixture.invalid" {
				t.Fatal("unexpected lookup")
			}
			lookups++
			addresses := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
			if lookups == 2 {
				addresses = append(addresses, netip.MustParseAddr("::ffff:127.0.0.2"))
			}
			if lookups == 3 {
				return nil, errors.New("synthetic resolver fault")
			}
			return addresses, nil
		}),
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	endpoint := net.JoinHostPort("fixture.invalid", port)
	conn, err := policy.DialContext(t.Context(), "tcp", endpoint)
	if err != nil || conn.RemoteAddr().String() != listener.Addr().String() || lookups != 1 {
		t.Fatalf("connection did not use the single approved lookup: %v", err)
	}
	conn.Close()
	for _, want := range []error{ErrBlocked, ErrUnresolved} {
		if conn, err := policy.DialContext(t.Context(), "tcp", endpoint); conn != nil || !errors.Is(err, want) {
			t.Fatalf("wanted %v, got %v", want, err)
		}
	}
}

func TestDNSCNAMEAndMixedFamilies(t *testing.T) {
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, peer, err := packet.ReadFrom(buffer)
			if err != nil {
				return
			}
			if reply := dnsFixture(buffer[:n]); reply != nil {
				_, _ = packet.WriteTo(reply, peer)
			}
		}
	}()
	policy := Policy{Resolver: &net.Resolver{
		PreferGo: true, StrictErrors: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp4", packet.LocalAddr().String())
		},
	}}
	addresses, err := policy.Resolve(t.Context(), "public.fixture.invalid.")
	if err != nil || len(addresses) != 2 {
		t.Fatalf("CNAME with public IPv4 and IPv6 did not resolve: %v", err)
	}
	if addresses, err := policy.Resolve(t.Context(), "mixed.fixture.invalid."); addresses != nil || !errors.Is(err, ErrBlocked) {
		t.Fatalf("mixed CNAME answer was not rejected: %v", err)
	}
}

func dnsFixture(query []byte) []byte {
	const head = 12
	if len(query) < head+5 {
		return nil
	}
	var name []string
	end := head
	for end < len(query) && query[end] != 0 {
		width := int(query[end])
		if width > 63 || end+1+width >= len(query) {
			return nil
		}
		name = append(name, string(query[end+1:end+1+width]))
		end += width + 1
	}
	if len(name) != 3 || end+5 > len(query) {
		return nil
	}
	kind := binary.BigEndian.Uint16(query[end+1:])
	var address netip.Addr
	switch kind {
	case 1:
		address = netip.MustParseAddr("9.9.9.9")
	case 28:
		address = netip.MustParseAddr("2606:4700::1111")
		if strings.EqualFold(name[0], "mixed") {
			address = netip.MustParseAddr("fd12::1")
		}
	default:
		return nil
	}
	alias := []byte{5, 'a', 'l', 'i', 'a', 's', 0}
	addRecord := func(msg, owner []byte, kind uint16, content []byte) []byte {
		msg = append(msg, owner...)
		msg = binary.BigEndian.AppendUint16(msg, kind)
		msg = binary.BigEndian.AppendUint16(msg, 1)
		msg = binary.BigEndian.AppendUint32(msg, 60)
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(content)))
		return append(msg, content...)
	}
	reply := append([]byte(nil), query[:2]...)
	reply = append(reply, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0)
	reply = append(reply, query[head:end+5]...)
	reply = addRecord(reply, []byte{0xc0, 0x0c}, 5, alias)
	return addRecord(reply, alias, kind, address.AsSlice())
}
