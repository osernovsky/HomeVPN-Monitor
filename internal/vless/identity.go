package vless

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net"
	"strings"
)

type Description struct {
	ID        string
	Name      string
	Transport string
	Security  string
	Supported bool
}

// Describe shares validation with Parse and keeps an identity for well-formed
// links that use settings the current parser cannot apply.
func Describe(raw string) (Description, error) {
	uri, err := parseLink(raw)
	if err != nil {
		return Description{}, err
	}
	_, validationErr := uri.outbound(maps.Clone(uri.params))
	if validationErr != nil && validationErr != ErrUnsupported {
		return Description{}, validationErr
	}

	params := uri.canonicalParams()
	if err := canonicalExtra(params); err != nil {
		return Description{}, err
	}
	identity, err := uri.identity(params)
	if err != nil {
		return Description{}, err
	}
	transport, security := params["type"], params["security"]
	supported := validationErr == nil && (security == "tls" || security == "reality" || (security == "none" && transport == "ws"))
	return Description{
		ID: identity, Name: uri.name, Supported: supported,
		Transport: knownValue(transport, "raw", "ws", "grpc", "xhttp"),
		Security:  knownValue(security, "none", "tls", "reality"),
	}, nil
}

func knownValue(value string, known ...string) string {
	for _, item := range known {
		if item == value {
			return value
		}
	}
	return "other"
}

func (uri link) canonicalParams() vlessParams {
	params := maps.Clone(uri.params)
	defaults(params, "type", "tcp", "security", "none", "encryption", "none")
	switch params["type"] {
	case "tcp", "raw":
		params["type"] = "raw"
		if params["headerType"] == "none" || params["headerType"] == "" {
			delete(params, "headerType")
		}
	case "ws":
		defaults(params, "path", "/")
		dropEmpty(params, "host")
	case "grpc":
		defaults(params, "mode", "gun")
		dropEmpty(params, "authority", "serviceName")
	case "xhttp", "splithttp":
		params["type"] = "xhttp"
		defaults(params, "path", "/", "mode", "auto")
		dropEmpty(params, "host")
	}
	switch params["security"] {
	case "tls":
		defaults(params, "fp", "chrome", "sni", uri.address)
		params["sni"] = canonicalHost(params["sni"])
		dropEmpty(params, "ech", "pcs", "vcn", "alpn")
	case "reality":
		defaults(params, "sni", uri.address)
		params["sni"] = canonicalHost(params["sni"])
		params["sid"] = strings.ToLower(params["sid"])
		dropEmpty(params, "sid", "spx", "pqv")
	}
	for _, key := range []string{"allowInsecure", "insecure"} {
		if value := params[key]; value == "false" || value == "0" {
			delete(params, key)
		}
	}
	dropEmpty(params, "flow")
	return params
}

func defaults(params vlessParams, fields ...string) {
	for idx := 0; idx < len(fields); idx += 2 {
		if _, exists := params[fields[idx]]; !exists {
			params[fields[idx]] = fields[idx+1]
		}
	}
}

func dropEmpty(params vlessParams, keys ...string) {
	for _, key := range keys {
		if params[key] == "" {
			delete(params, key)
		}
	}
}

func canonicalExtra(params vlessParams) error {
	if params["type"] != "xhttp" {
		return nil
	}
	if params["extra"] == "" {
		delete(params, "extra")
		return nil
	}
	raw := params["extra"]
	keys := json.NewDecoder(strings.NewReader(raw))
	keys.UseNumber()
	if !json.Valid([]byte(raw)) || checkJSONKeys(keys) != nil {
		return ErrInvalid
	}
	var extra map[string]any
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&extra) != nil || extra == nil {
		return ErrInvalid
	}
	for key := range extra {
		switch strings.ToLower(key) {
		case "host", "path", "mode":
			// Xray applies these fields from the outer XHTTP object.
			delete(extra, key)
		}
	}
	if len(extra) == 0 {
		delete(params, "extra")
		return nil
	}
	canonical, err := json.Marshal(extra)
	if err != nil {
		return ErrInvalid
	}
	params["extra"] = string(canonical)
	return nil
}

// Reject repeated keys before decoding to a map, which would lose one value
// and could match a different effective Xray configuration.
func checkJSONKeys(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return ErrInvalid
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]struct{})
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return ErrInvalid
			}
			name = strings.ToLower(name)
			if _, exists := seen[name]; exists {
				return ErrInvalid
			}
			seen[name] = struct{}{}
			if err := checkJSONKeys(decoder); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for decoder.More() {
			if err := checkJSONKeys(decoder); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	if _, err := decoder.Token(); err != nil {
		return ErrInvalid
	}
	return nil
}

func canonicalHost(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return strings.ToLower(host)
}

func (uri link) identity(params vlessParams) (string, error) {
	id := uri.id
	if len(id) == 36 {
		id = strings.ToLower(id)
	}
	canonical, err := json.Marshal(struct {
		Address string
		Port    uint16
		ID      string
		Params  vlessParams
	}{canonicalHost(uri.address), uri.port, id, params})
	if err != nil {
		return "", ErrInvalid
	}
	digest := sha256.Sum256(append([]byte("homevpn-vless-v1\n"), canonical...))
	return hex.EncodeToString(digest[:]), nil
}
