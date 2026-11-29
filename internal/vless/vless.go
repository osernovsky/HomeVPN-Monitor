// Package vless parses links and produces Xray outbound settings.
package vless

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	ErrInvalid     = errors.New("invalid VLESS URI")
	ErrUnsupported = errors.New("unsupported VLESS option")
)

type Outbound struct {
	Protocol       string         `json:"protocol"`
	Settings       Settings       `json:"settings"`
	StreamSettings map[string]any `json:"streamSettings"`
}

type Settings struct {
	Address    string `json:"address"`
	Port       uint16 `json:"port"`
	ID         string `json:"id"`
	Encryption string `json:"encryption"`
	Flow       string `json:"flow,omitempty"`
}

type link struct {
	name, id, address string
	port              uint16
	params            vlessParams
}

func Parse(raw string) (Outbound, error) {
	uri, err := parseLink(raw)
	if err != nil {
		return Outbound{}, err
	}
	return uri.outbound(uri.params)
}

func parseLink(raw string) (link, error) {
	uri, err := url.Parse(raw)
	if err != nil || uri.Scheme != "vless" || uri.User == nil || (uri.Path != "" && uri.Path != "/") {
		return link{}, ErrInvalid
	}
	id, address := uri.User.Username(), uri.Hostname()
	port, err := strconv.ParseUint(uri.Port(), 10, 16)
	_, hasPassword := uri.User.Password()
	if err != nil || port == 0 || !validVLESSID(id) || !validNodeHost(address) || hasPassword {
		return link{}, ErrInvalid
	}
	params, err := parseVLESSParams(uri.RawQuery)
	if err != nil {
		return link{}, err
	}
	return link{name: uri.Fragment, id: id, address: address, port: uint16(port), params: params}, nil
}

func (uri link) outbound(params vlessParams) (Outbound, error) {
	encryption := params.take("encryption", "none")
	if encryption != "none" && !strings.HasPrefix(encryption, "mlkem768x25519plus.") {
		return Outbound{}, ErrUnsupported
	}
	flow := params.take("flow", "")
	network := params.take("type", "tcp")
	security := params.take("security", "none")
	stream, err := vlessTransport(params, network)
	if err != nil {
		return Outbound{}, err
	}
	if flow != "" && ((flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443") ||
		stream["network"] != "raw" || (security != "tls" && security != "reality")) {
		return Outbound{}, ErrUnsupported
	}
	if err := setVLESSSecurity(stream, params, security, uri.address); err != nil {
		return Outbound{}, err
	}
	if len(params) != 0 {
		return Outbound{}, ErrUnsupported
	}

	return Outbound{
		Protocol: "vless",
		Settings: Settings{
			Address: uri.address, Port: uri.port, ID: uri.id, Encryption: encryption, Flow: flow,
		},
		StreamSettings: stream,
	}, nil
}

func validVLESSID(id string) bool {
	if !utf8.ValidString(id) || strings.IndexFunc(id, unicode.IsControl) >= 0 {
		return false
	}
	if len(id) <= 30 {
		return id != ""
	}
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return false
	}
	data, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	return err == nil && len(data) == 16
}

func validNodeHost(host string) bool {
	if host == "" || strings.ContainsAny(host, "/\\@%[]") ||
		strings.IndexFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	return !strings.Contains(host, ":") || net.ParseIP(host) != nil
}

type vlessParams map[string]string

func parseVLESSParams(raw string) (vlessParams, error) {
	query, err := url.ParseQuery(raw)
	if err != nil {
		return nil, ErrInvalid
	}
	params := make(vlessParams, len(query))
	for key, values := range query {
		if len(values) != 1 || !utf8.ValidString(values[0]) || strings.IndexFunc(values[0], unicode.IsControl) >= 0 {
			return nil, ErrInvalid
		}
		params[key] = values[0]
	}
	return params, nil
}

func (p vlessParams) take(key, fallback string) string {
	if value, ok := p[key]; ok {
		delete(p, key)
		return value
	}
	return fallback
}

func vlessTransport(params vlessParams, network string) (map[string]any, error) {
	switch network {
	case "tcp", "raw":
		if header := params.take("headerType", "none"); header != "" && header != "none" {
			return nil, ErrUnsupported
		}
		return map[string]any{"network": "raw"}, nil
	case "ws":
		path := params.take("path", "/")
		if !strings.HasPrefix(path, "/") {
			return nil, ErrInvalid
		}
		return map[string]any{"network": "ws", "wsSettings": map[string]string{
			"path": path, "host": params.take("host", ""),
		}}, nil
	case "grpc":
		mode := params.take("mode", "gun")
		if mode != "gun" && mode != "multi" {
			return nil, ErrUnsupported
		}
		return map[string]any{"network": "grpc", "grpcSettings": map[string]any{
			"serviceName": params.take("serviceName", ""),
			"authority":   params.take("authority", ""),
			"multiMode":   mode == "multi",
		}}, nil
	case "xhttp", "splithttp":
		options, err := vlessXHTTP(params)
		if err != nil {
			return nil, err
		}
		return map[string]any{"network": "xhttp", "xhttpSettings": options}, nil
	default:
		return nil, ErrUnsupported
	}
}

func vlessXHTTP(params vlessParams) (map[string]any, error) {
	path := params.take("path", "/")
	if !strings.HasPrefix(path, "/") {
		return nil, ErrInvalid
	}
	mode := params.take("mode", "auto")
	switch mode {
	case "auto", "packet-up", "stream-up", "stream-one":
	default:
		return nil, ErrUnsupported
	}
	options := map[string]any{"path": path, "host": params.take("host", ""), "mode": mode}
	if raw := params.take("extra", ""); raw != "" {
		var extra map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &extra) != nil || extra == nil {
			return nil, ErrInvalid
		}
		for key := range extra {
			switch strings.ToLower(key) {
			case "downloadsettings", "extra":
				return nil, ErrUnsupported
			}
		}
		// Xray takes host, path and mode from the outer XHTTP settings.
		options["extra"] = extra
	}
	return options, nil
}

func setVLESSSecurity(stream map[string]any, params vlessParams, security, address string) error {
	for _, key := range []string{"allowInsecure", "insecure"} {
		if value := params.take(key, "false"); value != "0" && value != "false" {
			return ErrUnsupported
		}
	}
	stream["security"] = security
	switch security {
	case "none":
		return nil
	case "tls":
		sni, fingerprint := params.take("sni", address), params.take("fp", "chrome")
		if !validNodeHost(sni) || fingerprint == "" {
			return ErrInvalid
		}
		options := map[string]any{
			"serverName": sni, "fingerprint": fingerprint,
			"echConfigList":        params.take("ech", ""),
			"pinnedPeerCertSha256": params.take("pcs", ""),
			"verifyPeerCertByName": params.take("vcn", ""),
		}
		if alpn := params.take("alpn", ""); alpn != "" {
			protocols := strings.Split(alpn, ",")
			for _, protocol := range protocols {
				if protocol == "" || strings.IndexFunc(protocol, unicode.IsSpace) >= 0 {
					return ErrInvalid
				}
			}
			options["alpn"] = protocols
		}
		stream["tlsSettings"] = options
		return nil
	case "reality":
		if stream["network"] == "ws" {
			return ErrUnsupported
		}
		sni, fingerprint := params.take("sni", address), params.take("fp", "")
		key, shortID := params.take("pbk", ""), params.take("sid", "")
		decodedKey, keyErr := base64.RawURLEncoding.DecodeString(key)
		decodedID, idErr := hex.DecodeString(shortID)
		if !validNodeHost(sni) || fingerprint == "" || keyErr != nil || len(decodedKey) != 32 ||
			idErr != nil || len(decodedID) > 8 {
			return ErrInvalid
		}
		stream["realitySettings"] = map[string]string{
			"serverName": sni, "fingerprint": fingerprint, "password": key, "shortId": shortID,
			"spiderX": params.take("spx", ""), "mldsa65Verify": params.take("pqv", ""),
		}
		return nil
	default:
		return ErrUnsupported
	}
}
