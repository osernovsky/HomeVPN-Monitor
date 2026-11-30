package storage

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// NormalizeTarget normalizes the HTTPS origin and the empty path. It preserves escaped paths and
// raw queries because their spelling and order can affect the HTTP response.
func NormalizeTarget(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		strings.Contains(raw, "#") || strings.HasSuffix(u.Host, ":") {
		return "", ErrInvalid
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return "", ErrInvalid
		}
		host = ip.String()
	} else if strings.Contains(host, ":") || strings.HasPrefix(u.Host, "[") {
		return "", ErrInvalid
	} else {
		host = strings.ToLower(host)
	}
	port := u.Port()
	if port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return "", ErrInvalid
		}
		port = strconv.FormatUint(number, 10)
		if number == 443 {
			port = ""
		}
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}
