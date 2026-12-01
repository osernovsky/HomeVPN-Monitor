package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
	"github.com/osernovsky/HomeVPN-Monitor/internal/testxray"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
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
	const rejected = "vless://11111111-1111-4111-8111-111111111111@rejected.example.invalid:443?security=none&type=ws"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			fmt.Fprintln(w, fixture+"\nvless://malformed")
			return
		}
		fmt.Fprintln(w, fixture+"\n"+rejected+"\nssh://synthetic@foreign.example.invalid:22\n"+fixture)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	engine := testxray.Engine{Check: func(_ context.Context, out vless.Outbound) probe.Code {
		if out.StreamSettings["security"] == "none" {
			return probe.XrayConfig
		}
		return probe.OK
	}}
	importer := testxray.Importer(roots).WithCompatibility(engine.Resolve)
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
		if code == 0 && (result.Status != "ok" || !result.Report.Committed || result.Report.Accepted != 1 || result.Report.Rows != 4 ||
			result.Report.XrayRejected != 1 || result.Report.Foreign != 1 || result.Report.Duplicates != 1 || result.Report.Uncommitted != 0) {
			t.Fatal("the committed CLI report did not partition its rows")
		}
		if code != 0 && (result.Status != "error" || result.Report.Committed || result.Report.Accepted != 0) {
			t.Fatal("the CLI claimed a failed import was committed")
		}
		for _, private := range []string{"synthetic-private", "synthetic-subscription", state, "node.example.invalid", "rejected.example.invalid", "SyntheticDisplayName", "11111111-1111"} {
			if strings.Contains(output.String(), private) {
				t.Fatal("SQLite import revealed private data")
			}
		}
	}
	var output bytes.Buffer
	code := run(t.Context(), []string{"-url-file", "-"}, strings.NewReader(server.URL), &output, importer)
	var preview response
	if json.Unmarshal(output.Bytes(), &preview) != nil || code != 0 || preview.Status != "preview" || preview.Report.Compatible != 1 ||
		preview.Report.Committed || preview.Report.Accepted != 0 || preview.Report.Uncommitted != 1 {
		t.Fatal("a one-off preview claimed a SQLite commit")
	}
}
