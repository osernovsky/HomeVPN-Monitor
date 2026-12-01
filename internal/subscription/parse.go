package subscription

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/osernovsky/HomeVPN-Monitor/internal/privateinput"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

var uriLine = regexp.MustCompile(`(?m)^[\t ]*[A-Za-z][A-Za-z0-9+.-]*://`)

func parse(body []byte) ([]Node, Report, error) {
	text, format, err := decode(body)
	report := Report{Format: format}
	if err != nil {
		return nil, report, err
	}
	type classKey struct{ transport, security string }
	classes := make(map[classKey]ClassCount)
	seen := make(map[string]struct{})
	var nodes []Node
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		report.Rows++
		if len(line) > privateinput.MaxSize || strings.IndexFunc(line, unicode.IsControl) >= 0 {
			report.Invalid++
			continue
		}
		if isForeign(line) {
			report.Foreign++
			continue
		}
		metadata, err := vless.Describe(line)
		if err != nil {
			report.Invalid++
			continue
		}
		if _, exists := seen[metadata.ID]; exists {
			report.Duplicates++
			continue
		}
		seen[metadata.ID] = struct{}{}
		node := Node{
			ID: metadata.ID, Name: metadata.Name, URI: line,
			Transport: metadata.Transport, Security: metadata.Security,
			Supported: metadata.Supported, Active: true,
		}
		nodes = append(nodes, node)
		key := classKey{node.Transport, node.Security}
		count := classes[key]
		count.Transport, count.Security = key.transport, key.security
		if node.Supported {
			count.Supported++
			report.Supported++
		} else {
			count.Unsupported++
			report.Unsupported++
			report.ParserRejected++
		}
		classes[key] = count
	}
	for _, count := range classes {
		report.Classes = append(report.Classes, count)
	}
	sort.Slice(report.Classes, func(i, j int) bool {
		a, b := report.Classes[i], report.Classes[j]
		if a.Security == b.Security {
			return a.Transport < b.Transport
		}
		return a.Security < b.Security
	})
	report.Uncommitted = report.Supported
	if report.Invalid != 0 {
		return nil, report, ErrInvalid
	}
	if report.Supported == 0 {
		return nil, report, ErrNoUsable
	}
	return nodes, report, nil
}

// Foreign protocol URIs can be counted without interpreting their settings.
// A candidate with another shape is ambiguous and prevents reconciliation.
func isForeign(line string) bool {
	scheme, _, found := strings.Cut(line, "://")
	if !found {
		return false
	}
	switch strings.ToLower(scheme) {
	case "ss", "ssr", "ssh", "vmess", "trojan", "hy2", "hysteria", "hysteria2", "tuic", "wireguard", "wg", "anytls", "socks", "socks5":
		u, err := url.Parse(line)
		return err == nil && u.Hostname() != ""
	default:
		return false
	}
}

func cleanText(raw string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\uFEFF"))
}

func listText(text string) bool {
	return text != "" && !strings.ContainsRune("<{[", rune(text[0])) && uriLine.MatchString(text)
}

func decode(body []byte) (text, format string, err error) {
	if !utf8.Valid(body) {
		return "", "", ErrFormat
	}
	text = cleanText(string(body))
	if text == "" {
		return "", "", ErrEmpty
	}
	if listText(text) {
		return text, "plain", nil
	}
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			return -1
		}
		return r
	}, text)
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		decoded, decodeErr := encoding.Strict().DecodeString(compact)
		if decodeErr != nil || !utf8.Valid(decoded) {
			continue
		}
		if text := cleanText(string(decoded)); listText(text) {
			return text, "base64", nil
		}
	}
	return "", "", ErrFormat
}
