package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/monitor"
	"github.com/osernovsky/HomeVPN-Monitor/internal/privateinput"
	"github.com/osernovsky/HomeVPN-Monitor/internal/status"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
)

const usage = `Usage: homevpn-status -state-dir DIR [options]

  -state-dir DIR          Existing private SQLite state directory.
  -subscription NAME     Subscription name (default: default).
  -vpn-url HTTPS_URL     VPN target without a query (default: https://youtube.com/).
  -vpn-url-file FILE     Private file with the complete VPN target, including any query.
  -interval DURATION     Monitor interval (default: 5m).
  -stale-after DURATION  Override the staleness threshold (default: twice the interval).
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, output io.Writer) int {
	flags := flag.NewFlagSet("homevpn-status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	state := flags.String("state-dir", "", "")
	name := flags.String("subscription", "default", "")
	target := flags.String("vpn-url", "", "")
	targetFile := flags.String("vpn-url-file", "", "")
	interval := flags.Duration("interval", monitor.DefaultInterval, "")
	staleAfter := flags.Duration("stale-after", 0, "")
	err := flags.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprint(output, usage)
		return 0
	}
	encoder := json.NewEncoder(output)
	if err != nil || flags.NArg() != 0 || *state == "" || *name == "" || *interval <= 0 || *staleAfter < 0 {
		return diagnostic(encoder, "invalid_arguments", 2)
	}
	vpn, err := readTarget(*target, *targetFile)
	if err != nil {
		return diagnostic(encoder, "invalid_vpn_target", 2)
	}
	reader, err := storage.OpenReader(ctx, *state)
	if err != nil {
		return reportError(encoder, err)
	}
	defer reader.Close()
	result, err := status.Capture(ctx, reader, status.Settings{
		Subscription: *name, Target: vpn, Interval: *interval, StaleAfter: *staleAfter,
	}, time.Now())
	if err != nil {
		return reportError(encoder, err)
	}
	if encoder.Encode(result) != nil {
		return 1
	}
	return 0
}

func readTarget(raw, path string) (string, error) {
	if path != "" {
		if raw != "" {
			return "", status.ErrSettings
		}
		text, err := privateinput.ReadFile(path)
		if err != nil {
			return "", err
		}
		return storage.NormalizeTarget(text)
	}
	if raw == "" {
		return monitor.DefaultVPNURL, nil
	}
	target, err := url.Parse(raw)
	if err != nil || target.RawQuery != "" || target.ForceQuery {
		return "", status.ErrSettings
	}
	return storage.NormalizeTarget(raw)
}

func reportError(encoder *json.Encoder, err error) int {
	var storageError storage.Error
	switch {
	case errors.Is(err, storage.ErrInvalid), errors.Is(err, status.ErrSettings):
		return diagnostic(encoder, "invalid_arguments", 2)
	case errors.Is(err, context.DeadlineExceeded):
		return diagnostic(encoder, "snapshot_timeout", 1)
	case errors.Is(err, context.Canceled):
		return diagnostic(encoder, "cancelled", 1)
	case errors.As(err, &storageError):
		return diagnostic(encoder, string(storageError), 1)
	default:
		return diagnostic(encoder, "storage_database", 1)
	}
}

func diagnostic(encoder *json.Encoder, category string, code int) int {
	_ = encoder.Encode(map[string]string{"status": "error", "error_category": category})
	return code
}
