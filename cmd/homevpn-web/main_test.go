package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebRejectsInvalidOptionsWithoutReflectingThem(t *testing.T) {
	for _, test := range []struct {
		args          []string
		errorCategory string
	}{
		{[]string{"-listen", "192.0.2.1:8080"}, "invalid_listen_address"},
		{[]string{"-listen", "192.0.2.1:8080", "-public-origin", "https://panel.example.invalid"}, "invalid_proxy_configuration"},
		{[]string{"-trusted-proxy", "192.0.2.2"}, "invalid_proxy_configuration"},
		{[]string{"-public-origin", "https://panel.example.invalid/?secret=private-fixture", "-trusted-proxy", "192.0.2.2"}, "invalid_proxy_configuration"},
		{[]string{"-listen", "0.0.0.0:8080", "-public-origin", "https://panel.example.invalid", "-trusted-proxy", "192.0.2.2"}, "invalid_listen_address"},
		{[]string{"-public-origin", "https://panel.example.invalid", "-trusted-proxy", "0.0.0.0/0"}, "invalid_proxy_configuration"},
		{[]string{"-vpn-url", "https://example.invalid/?secret=private-fixture"}, "invalid_vpn_target"},
		{[]string{"-interval", "0s"}, "invalid_arguments"},
		{[]string{"-stale-after", "-5m"}, "invalid_arguments"},
	} {
		dir := filepath.Join(t.TempDir(), "private-state")
		var output bytes.Buffer
		if code := run(t.Context(), append([]string{"-state-dir", dir}, test.args...), &output); code != 2 ||
			!strings.Contains(output.String(), test.errorCategory) || strings.Contains(output.String(), "private-") {
			t.Fatal("bad argument did not produce an anonymous diagnostic")
		}
	}
}
