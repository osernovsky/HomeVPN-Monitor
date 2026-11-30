package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

func TestCLIPrivateInputAndRedaction(t *testing.T) {
	const private = "http://example.invalid/subscription?token=synthetic-private-token"
	filename := filepath.Join(t.TempDir(), "private-url")
	for _, test := range []struct {
		name     string
		readFrom string
		mode     os.FileMode
		code     int
		category string
	}{
		{"stdin", "-", 0, 1, "invalid_url"},
		{"closed file", filename, 0o600, 1, "invalid_url"},
		{"shared file", filename, 0o644, 2, "invalid_input"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.mode != 0 {
				if err := os.WriteFile(filename, []byte(private+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filename, test.mode); err != nil {
					t.Fatal(err)
				}
			}
			var output bytes.Buffer
			code := run(t.Context(), []string{"-url-file", test.readFrom}, strings.NewReader(private), &output, subscription.NewImporter())
			var result response
			if json.Unmarshal(output.Bytes(), &result) != nil ||
				code != test.code || result.Status != "error" || result.Category != test.category ||
				strings.Contains(output.String(), "synthetic-private") {
				t.Fatal("incorrect or unredacted CLI response")
			}
		})
	}
}

func TestCLIStatePersistsAndOutputIsRedacted(t *testing.T) {
	const fixture = "vless://11111111-1111-4111-8111-111111111111@node.example.invalid:443?security=tls#SyntheticDisplayName"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			fmt.Fprintln(w, fixture+"\nvless://malformed")
			return
		}
		fmt.Fprintln(w, fixture)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	importer := subscription.NewImporterWithRoots(roots)
	state := filepath.Join(t.TempDir(), "private-state")
	for _, test := range []struct {
		path     string
		code     int
		category string
		changes  subscription.ChangeCounts
	}{
		{"", 1, "subscription_url_required", subscription.ChangeCounts{}},
		{"/current?token=synthetic-private", 0, "", subscription.ChangeCounts{New: 1}},
		{"/broken?token=synthetic-private", 1, "invalid_entries", subscription.ChangeCounts{}},
		{"", 0, "", subscription.ChangeCounts{Existing: 1}},
	} {
		var source string
		args := []string{"-state-dir", state, "-subscription", "synthetic-subscription"}
		if test.path != "" {
			source = server.URL + test.path
			args = append(args, "-url-file", "-")
		}
		var output bytes.Buffer
		code := run(t.Context(), args, strings.NewReader(source), &output, importer)
		var result response
		if json.Unmarshal(output.Bytes(), &result) != nil || code != test.code || result.Category != test.category || result.Report.Changes != test.changes {
			t.Fatal("unexpected response or exit status from the SQLite import")
		}
		for _, private := range []string{"synthetic-private", "synthetic-subscription", state, "node.example.invalid", "SyntheticDisplayName", "11111111-1111"} {
			if strings.Contains(output.String(), private) {
				t.Fatal("SQLite import revealed private data")
			}
		}
	}
}
