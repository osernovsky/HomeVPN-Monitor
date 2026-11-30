package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInvalidSettingsAreRedactedAndLeaveStateUntouched(t *testing.T) {
	for _, args := range [][]string{
		{"-parallel", "0"}, {"-interval", "-5m"}, {"-timeout", "0s"},
		{"-control-url", "http://private.example.invalid"},
		{"-vpn-url", "https://private.example.invalid/?token=synthetic-private"},
		{"-vpn-url", "https://user:synthetic-private@example.invalid/"},
		{"-control-url", "https://example.invalid", "-control-url-file", "synthetic-private"},
	} {
		state := filepath.Join(t.TempDir(), "state")
		var output bytes.Buffer
		if code := run(t.Context(), append([]string{"-state-dir", state}, args...), &output); code != 2 ||
			strings.Contains(output.String(), "private") || strings.Contains(output.String(), state) {
			t.Fatal("expected anonymous argument error")
		}
		if _, err := os.Stat(state); !os.IsNotExist(err) {
			t.Fatal("invalid settings created persistent state")
		}
	}
}

func TestTargetWithSecretQueryRequiresPrivateFile(t *testing.T) {
	const fixture = "https://example.invalid/?token=synthetic-private"
	path := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(path, []byte(fixture+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := target("", path, ""); err != nil || got != fixture {
		t.Fatal("a private target file should preserve the HTTPS query")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := target("", path, ""); err == nil {
		t.Fatal("a target file readable by other users must be rejected")
	}
}
