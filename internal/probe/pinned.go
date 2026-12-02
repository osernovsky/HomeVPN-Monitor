package probe

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/osernovsky/HomeVPN-Monitor/internal/outbound"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

// ResolveVPN checks the node and selects one approved address for the temporary
// Xray configuration. Each probe resolves again, independently of the import.
func ResolveVPN(ctx context.Context, policy outbound.Policy, node vless.Outbound) (netip.Addr, error) {
	if err := checkVPNOptions(node); err != nil {
		return netip.Addr{}, err
	}
	addresses, err := policy.Resolve(ctx, node.Settings.Address)
	if err != nil {
		return netip.Addr{}, err
	}
	return addresses[0], nil
}

func checkVPNOptions(node vless.Outbound) error {
	settings, _ := node.StreamSettings["tlsSettings"].(map[string]any)
	ech, _ := settings["echConfigList"].(string)
	// Xray v26.11.9 treats a URL in this field as a second outbound
	// destination. A static ECH config performs no additional DNS lookup.
	if strings.Contains(ech, "://") {
		return outbound.ErrBlocked
	}
	return nil
}

// pinOutbound changes only the temporary Xray destination. Explicit TLS and
// Reality names are already populated by vless.Parse. Preserve Xray v26.11.9
// transport defaults that otherwise derive a logical name from the destination.
func pinOutbound(node vless.Outbound, address netip.Addr) vless.Outbound {
	original := node.Settings.Address
	node.Settings.Address = address.String()
	if original == node.Settings.Address {
		return node
	}
	stream := maps.Clone(node.StreamSettings)
	security := stream["security"]
	switch stream["network"] {
	case "xhttp":
		if security == "none" {
			options := maps.Clone(stream["xhttpSettings"].(map[string]any))
			if options["host"] == "" {
				options["host"] = original
			}
			stream["xhttpSettings"] = options
		}
	case "ws":
		if security == "none" {
			options := maps.Clone(stream["wsSettings"].(map[string]string))
			if options["host"] == "" {
				options["host"] = original
			}
			stream["wsSettings"] = options
		}
	case "grpc":
		options := maps.Clone(stream["grpcSettings"].(map[string]any))
		if options["authority"] == "" {
			switch security {
			case "none":
				if _, err := netip.ParseAddr(original); err != nil {
					options["authority"] = original
				}
			case "reality":
				options["authority"] = net.JoinHostPort(original, strconv.Itoa(int(node.Settings.Port)))
			}
		}
		stream["grpcSettings"] = options
	}
	node.StreamSettings = stream
	return node
}
