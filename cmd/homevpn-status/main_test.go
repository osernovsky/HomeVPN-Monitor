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

	"github.com/osernovsky/HomeVPN-Monitor/internal/status"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

func TestStatusCLIUsesExistingDatabase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "vless://synthetic-local-key@synthetic-node.example.invalid:443?type=ws&security=tls#Fixture")
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	writer, err := storage.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	if _, err := writer.RefreshSubscription(t.Context(), "default", server.URL+"/private-fixture", subscription.NewImporterWithRoots(roots)); err != nil {
		t.Fatal(err)
	}
	server.Close() // The CLI has only local SQLite data available from the fixture.
	var output bytes.Buffer
	if code := run(t.Context(), []string{"-state-dir", dir}, &output); code != 0 {
		t.Fatalf("read existing database exited %d", code)
	}
	var snapshot status.Snapshot
	if err := json.Unmarshal(output.Bytes(), &snapshot); err != nil || snapshot.Target != "https://youtube.com/" || snapshot.Summary.Unknown != 1 ||
		snapshot.IntervalMS != 300000 || snapshot.StaleAfterMS != 600000 || len(snapshot.Nodes) != 1 || snapshot.Nodes[0].Name != "Fixture" {
		t.Fatal("the CLI did not encode the default numeric snapshot")
	}
	for _, marker := range []string{"synthetic-local-key", "synthetic-node", "private-fixture", "vless://", dir} {
		if strings.Contains(output.String(), marker) {
			t.Fatal("the CLI exposed a private fixture")
		}
	}
	output.Reset()
	if code := run(t.Context(), []string{"-state-dir", dir, "-subscription", "private-unknown-name"}, &output); code != 1 ||
		!strings.Contains(output.String(), `"error_category":"storage_not_found"`) || strings.Contains(output.String(), "private-unknown-name") {
		t.Fatal("an unknown subscription returned a non-redacted diagnostic")
	}
}

func TestStatusCLIFixedErrors(t *testing.T) {
	for _, test := range []struct {
		args     []string
		code     int
		category string
	}{
		{nil, 1, "storage_missing"},
		{[]string{"-interval", "0"}, 2, "invalid_arguments"},
		{[]string{"-stale-after", "-5m"}, 2, "invalid_arguments"},
		{[]string{"-vpn-url", "https://example.invalid/?token=synthetic-private"}, 2, "invalid_vpn_target"},
		{[]string{"-vpn-url", "https://example.invalid/", "-vpn-url-file", "synthetic-private"}, 2, "invalid_vpn_target"},
	} {
		dir := filepath.Join(t.TempDir(), "private-fixture")
		var output bytes.Buffer
		args := append([]string{"-state-dir", dir}, test.args...)
		if code := run(t.Context(), args, &output); code != test.code || !strings.Contains(output.String(), `"error_category":"`+test.category+`"`) ||
			strings.Contains(output.String(), "private") {
			t.Fatalf("bad diagnostic for %s", test.category)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatal("reading created a state directory")
		}
	}
}

func TestPrivateTargetFile(t *testing.T) {
	const fixture = "https://example.invalid/fixture?token=synthetic-private"
	path := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(path, []byte(fixture+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if target, err := status.ReadTarget("", path, ""); err != nil || target != fixture {
		t.Fatal("a private target file did not retain its query for series selection")
	}
}
