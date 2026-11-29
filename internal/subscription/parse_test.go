package subscription

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
)

const syntheticID = "00000000-0000-4000-8000-000000000011"

func link(host, query, label string) string {
	return "vless://" + syntheticID + "@" + host + ":443?" + query + "#" + label
}

func TestSubscriptionEncodings(t *testing.T) {
	raw := "\uFEFF\r\n" + link("node.example.invalid", "security=tls&type=tcp", "Demo%20Node???") + "\r\n\r\n"
	variants := []struct {
		name, body, format string
	}{
		{"plain", raw, "plain"},
		{"standard", base64.StdEncoding.EncodeToString([]byte(raw)), "base64"},
		{"raw standard", base64.RawStdEncoding.EncodeToString([]byte(raw)), "base64"},
		{"URL-safe", base64.URLEncoding.EncodeToString([]byte(raw)), "base64"},
		{"raw URL-safe", base64.RawURLEncoding.EncodeToString([]byte(raw)), "base64"},
	}
	for _, test := range variants {
		t.Run(test.name, func(t *testing.T) {
			nodes, report, err := parse([]byte(test.body))
			if err != nil || len(nodes) != 1 || report.Format != test.format || report.Supported != 1 {
				t.Fatalf("parse failed: %v, %+v", err, report)
			}
			if nodes[0].Name != "Demo Node???" || nodes[0].Transport != "raw" || nodes[0].Security != "tls" {
				t.Fatal("incorrect decoded label or classification")
			}
		})
	}
}

func TestNormalizedIdentityAndDeduplication(t *testing.T) {
	first := link("NODE.example.invalid", "type=tcp&security=tls&alpn=h2%2Chttp%2F1.1", "Before")
	second := link("node.example.invalid", "alpn=h2,http%2f1.1&security=tls&type=raw&encryption=none&fp=chrome", "After")
	nodes, report, err := parse([]byte(first + "\n" + second))
	if err != nil || len(nodes) != 1 || report.Duplicates != 1 || nodes[0].Name != "Before" {
		t.Fatalf("expected one deduplicated node: %v, %+v", err, report)
	}
	id := nodes[0].ID
	nodes, _, err = parse([]byte(second))
	if err != nil || len(nodes) != 1 || nodes[0].ID != id || nodes[0].Name != "After" {
		t.Fatal("rename and equivalent parameter ordering changed the identity")
	}
}

func TestIdentityTracksSignificantSettings(t *testing.T) {
	baseline := link("node.example.invalid", "security=tls&type=xhttp&sni=tls.example.invalid&path=%2Fa", "Demo")
	first, _, err := parse([]byte(baseline))
	if err != nil {
		t.Fatal(err)
	}
	reality := "type=xhttp&security=reality&sni=tls.example.invalid&path=%2Fa&fp=chrome&pbk=" +
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for name, variant := range map[string]string{
		"address":   strings.Replace(baseline, "@node.", "@other.", 1),
		"port":      strings.Replace(baseline, ":443?", ":8443?", 1),
		"UUID":      strings.Replace(baseline, syntheticID, "00000000-0000-4000-8000-000000000012", 1),
		"transport": strings.Replace(baseline, "type=xhttp", "type=ws", 1),
		"security":  link("node.example.invalid", reality, "Demo"),
		"SNI":       strings.Replace(baseline, "sni=tls.", "sni=other.", 1),
		"path":      strings.Replace(baseline, "%2Fa", "%2Fb", 1),
		"mode":      strings.Replace(baseline, "#", "&mode=packet-up#", 1),
	} {
		t.Run(name, func(t *testing.T) {
			nodes, _, err := parse([]byte(variant))
			if err != nil || len(nodes) != 1 || nodes[0].ID == first[0].ID {
				t.Fatalf("significant change was merged: %v", err)
			}
		})
	}
}

func TestXHTTPExtraIdentity(t *testing.T) {
	uri := func(extra string) string {
		return link("node.example.invalid", "type=xhttp&security=tls&path=%2Fstream&extra="+url.QueryEscape(extra), "Demo")
	}
	body := strings.Join([]string{
		uri(`{"path":"/stream","xmux":{"maxConnections":1,"maxConcurrency":"16-32"},"noGRPCHeader":true}`),
		uri(`{ "noGRPCHeader": true, "xmux": {"maxConcurrency":"16-32","maxConnections":1} }`),
		uri(`{"xmux":{"maxConnections":2,"maxConcurrency":"16-32"},"noGRPCHeader":true}`),
	}, "\n")
	nodes, report, err := parse([]byte(body))
	if err != nil || len(nodes) != 2 || report.Duplicates != 1 {
		t.Fatalf("unexpected identity for XHTTP extra: %v, %+v", err, report)
	}
}

func TestMixedSubscriptionClassification(t *testing.T) {
	body := strings.Join([]string{
		link("supported.example.invalid", "security=tls&type=grpc", "TLS"),
		link("ws.example.invalid", "security=none&type=ws", "WS"),
		link("unsupported.example.invalid", "security=tls&type=kcp&seed=test", "Other"),
		link("unsupported.example.invalid", "seed=test&type=kcp&security=tls", "Renamed"),
		"hysteria2://fixture@other.example.invalid:443",
	}, "\n")
	nodes, report, err := parse([]byte(body))
	if err != nil || len(nodes) != 3 || report.Supported != 2 || report.Unsupported != 1 ||
		report.Duplicates != 1 || report.Foreign != 1 {
		t.Fatalf("unexpected mixed subscription: %v, %+v", err, report)
	}
	if !nodes[1].Supported || nodes[1].Security != "none" || nodes[2].Supported || nodes[2].Transport != "other" {
		t.Fatal("incorrect WS or unsupported classification")
	}
}

func TestInvalidSubscriptionResponses(t *testing.T) {
	valid := link("node.example.invalid", "security=tls", "Demo")
	cases := []struct {
		name, body string
		err        Error
	}{
		{"empty", "\uFEFF\r\n  ", ErrEmpty},
		{"HTML", "<html>\n" + valid + "\n</html>", ErrFormat},
		{"JSON array", `["` + valid + `"]`, ErrFormat},
		{"arbitrary Base64", base64.StdEncoding.EncodeToString([]byte("not a subscription")), ErrFormat},
		{"non-UTF-8", string([]byte{0xff}), ErrFormat},
		{"foreign only", "hysteria2://fixture@other.example.invalid:443", ErrNoUsable},
		{"unsupported only", link("node.example.invalid", "type=kcp&security=tls", "Demo"), ErrNoUsable},
		{"invalid URL", "vless://wrong", ErrInvalid},
		{"partial corruption", valid + "\nvless://wrong", ErrInvalid},
		{"unexpected scheme in mixed response", valid + "\nhttps://example.invalid/error", ErrInvalid},
		{"duplicate security value", valid + "\n" + link("node.example.invalid", "security=tls&security=none", "Demo"), ErrInvalid},
		{"ambiguous XHTTP extra", valid + "\n" + link("node.example.invalid",
			"security=tls&type=xhttp&extra="+url.QueryEscape("{\"xmux\":{\"maxConnections\":1,\"maxConnections\":2}}"), "Demo"), ErrInvalid},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			nodes, _, err := parse([]byte(test.body))
			if !errors.Is(err, test.err) || nodes != nil {
				t.Fatalf("expected %v and no candidate snapshot, got %v", test.err, err)
			}
		})
	}
}
