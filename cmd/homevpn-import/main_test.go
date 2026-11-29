package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
			code := run(t.Context(), []string{"-url-file", test.readFrom}, strings.NewReader(private), &output)
			var result response
			if json.Unmarshal(output.Bytes(), &result) != nil ||
				code != test.code || result.Status != "error" || result.Category != test.category ||
				strings.Contains(output.String(), "synthetic-private") {
				t.Fatal("incorrect or unredacted CLI response")
			}
		})
	}
}
