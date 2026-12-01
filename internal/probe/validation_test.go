package probe

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

func TestLocalValidationDistinguishesErrorsAndRemovesTemporaryConfig(t *testing.T) {
	outbound, err := vless.Parse("vless://11111111-1111-4111-8111-111111111111@127.0.0.1:443?security=tls")
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct {
		name, script string
		want         Code
	}{
		{"confirmation", "printf 'Configuration OK.\\n'", OK},
		{"late log after confirmation", "printf 'Configuration OK.\\n[Info] synthetic log\\n'", OK},
		{"unconfirmed exit zero", "exit 0", XrayValidation},
		{"config file error", "printf 'Failed to start: main: failed to load config files: synthetic\\n'; exit 23", XrayValidation},
		{"outbound error", "printf 'Failed to start: main: failed to load config files: fixture > infra/conf: failed to build outbound config with tag synthetic\\n'; exit 23", XrayConfig},
		{"abnormal exit", "exit 1", XrayValidation},
		{"timeout", "exec sleep 30", Timeout},
	} {
		t.Run(spec.name, func(t *testing.T) {
			temp := t.TempDir()
			t.Setenv("TMPDIR", temp)
			lim := 5 * time.Second
			if spec.want == Timeout {
				lim = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), lim)
			defer cancel()
			path := filepath.Join(t.TempDir(), "synthetic-xray")
			script := "#!/bin/sh\n[ \"$1\" = run ] && [ \"$2\" = -config ] && [ -f \"$3\" ] && [ \"$4\" = -test ] || exit 99\n" + spec.script + "\n"
			if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			if got := (Engine{Binary: path}).Validate(ctx, outbound); got != spec.want {
				t.Fatalf("test mode returned %q, want %q", got, spec.want)
			}
			entries, err := os.ReadDir(temp)
			if err != nil || len(entries) != 0 {
				t.Fatal("test-mode temporary configuration was retained")
			}
		})
	}
}
