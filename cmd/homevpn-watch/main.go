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
	"path/filepath"
	"strings"
	"syscall"

	"github.com/osernovsky/HomeVPN-Monitor/internal/buildinfo"
	"github.com/osernovsky/HomeVPN-Monitor/internal/monitor"
	"github.com/osernovsky/HomeVPN-Monitor/internal/monitorconfig"
	"github.com/osernovsky/HomeVPN-Monitor/internal/privateinput"
	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
)

const usage = `Usage: homevpn-watch -state-dir DIR [options]

  -state-dir DIR          Private state directory used by homevpn-import.
  -subscription NAME      Subscription name (default: default).
  -xray PATH              Xray executable (default: HOMEVPN_XRAY, then xray).
  -interval DURATION      Time between scheduled starts (default: 5m).
  -parallel NUMBER        Maximum concurrent VPN checks (default: 3).
  -timeout DURATION       Time budget for a node and for each control request (default: 10s).
  -control-url HTTPS_URL  Direct control target (default: https://yandex.ru/internet/).
  -vpn-url HTTPS_URL      VPN target (default: https://youtube.com/).
  -control-url-file FILE  Private file for the direct HTTPS URL, including any query.
  -vpn-url-file FILE      Private file for the VPN HTTPS URL, including any query.
  -once                   Run one cycle and exit.

  Saved monitor settings take precedence over the startup interval, parallelism,
  timeout and target options. Without a saved file, these options seed the watcher.
`

func main() {
	if buildinfo.PrintVersion(os.Args[1:], os.Stdout) {
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, output io.Writer) int {
	flags := flag.NewFlagSet("homevpn-watch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	state := flags.String("state-dir", "", "")
	binary := flags.String("xray", "", "")
	once := flags.Bool("once", false, "")
	control := flags.String("control-url", os.Getenv("HOMEVPN_CONTROL_URL"), "")
	vpn := flags.String("vpn-url", os.Getenv("HOMEVPN_VPN_URL"), "")
	controlFile := flags.String("control-url-file", "", "")
	vpnFile := flags.String("vpn-url-file", "", "")
	name := flags.String("subscription", "default", "")
	interval := flags.Duration("interval", monitor.DefaultInterval, "")
	parallel := flags.Int("parallel", monitor.DefaultParallelism, "")
	timeout := flags.Duration("timeout", monitor.DefaultTimeout, "")
	err := flags.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprint(output, usage)
		return 0
	}
	encoder := json.NewEncoder(output)
	if err != nil || flags.NArg() != 0 || *state == "" || *name == "" || *interval <= 0 || *parallel <= 0 || *timeout <= 0 {
		return startupError(encoder, "invalid_arguments", 2)
	}
	controlURL, err := target(*control, *controlFile, monitor.DefaultControlURL)
	if err != nil {
		return startupError(encoder, "invalid_control_target", 2)
	}
	vpnURL, err := target(*vpn, *vpnFile, monitor.DefaultVPNURL)
	if err != nil {
		return startupError(encoder, "invalid_vpn_target", 2)
	}
	configured := monitorconfig.ConfiguredXray(*binary)
	if configured == "" {
		configured = "xray"
	}
	var xray string
	if strings.ContainsRune(configured, filepath.Separator) {
		// Keep the configured path usable if the binary is temporarily absent.
		// Each cycle already checks the core before any VPN probe.
		xray, err = filepath.Abs(configured)
		if err != nil {
			return startupError(encoder, "xray_start", 1)
		}
	} else {
		var code probe.Code
		xray, code = probe.Executable(configured)
		if code != probe.OK {
			return startupError(encoder, string(code), 1)
		}
	}
	store, err := storage.Open(ctx, *state)
	if err != nil {
		if ctx.Err() != nil {
			return 0
		}
		return startupError(encoder, "sqlite_open", 1)
	}
	defer store.Close()
	service, err := monitor.New(monitor.Settings{
		Subscription: *name, ControlURL: controlURL, VPNURL: vpnURL,
		Interval: *interval, Parallelism: *parallel, Timeout: *timeout,
	}, store, probe.Engine{Binary: xray})
	if err != nil {
		return startupError(encoder, "invalid_arguments", 2)
	}
	watcher, err := monitorconfig.StartWatcher(*state)
	if errors.Is(err, monitorconfig.ErrBusy) {
		return startupError(encoder, "watcher_already_running", 1)
	}
	if err != nil {
		return startupError(encoder, "watcher_control_unavailable", 1)
	}
	defer watcher.Close()
	watcher.SetXrayPath(xray)
	var lastStatus string
	err = service.RunConfigured(ctx, *once, watcher, func(summary monitor.Summary) error {
		lastStatus = summary.Status
		return encoder.Encode(summary)
	})
	var configErr monitorconfig.Error
	if errors.As(err, &configErr) {
		return startupError(encoder, string(configErr), 1)
	}
	if err != nil || (*once && lastStatus == "skipped") {
		return 1
	}
	return 0
}

func target(raw, path, fallback string) (string, error) {
	if path != "" {
		if raw != "" {
			return "", monitor.ErrSettings
		}
		text, err := privateinput.ReadFile(path)
		if err != nil {
			return "", monitor.ErrSettings
		}
		return storage.NormalizeTarget(text)
	}
	if raw == "" {
		return fallback, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.RawQuery != "" || parsed.ForceQuery {
		return "", monitor.ErrSettings
	}
	return storage.NormalizeTarget(raw)
}

func startupError(encoder *json.Encoder, category string, code int) int {
	_ = encoder.Encode(map[string]string{"status": "error", "error_category": category})
	return code
}
