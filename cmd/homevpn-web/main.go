package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/monitor"
	"github.com/osernovsky/HomeVPN-Monitor/internal/status"
	"github.com/osernovsky/HomeVPN-Monitor/internal/webpanel"
)

const usage = `Usage: homevpn-web -state-dir DIR [options]

  -state-dir DIR          Existing private SQLite state directory.
  -subscription NAME     Subscription name (default: default).
  -xray PATH             Shared Xray path when there is no live watcher (also HOMEVPN_XRAY).
  -vpn-url HTTPS_URL     Fallback VPN target (default: https://youtube.com/).
  -vpn-url-file FILE     Private file with the complete VPN target, including any query.
  -interval DURATION     Fallback display interval (default: 5m).
  -stale-after DURATION  Override the staleness threshold (default: twice the interval).
  -listen HOST:PORT      HTTP listener (default: 127.0.0.1:8080).
  -public-origin URL    Exact external HTTPS origin. Requires -trusted-proxy.
  -trusted-proxy IP     Immediate proxy IP or CIDR. Repeat for more peers.

  A live watcher confirmation supersedes the fallback target and interval.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, output io.Writer) int {
	flags := flag.NewFlagSet("homevpn-web", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stateDir := flags.String("state-dir", "", "")
	name := flags.String("subscription", "default", "")
	xray := flags.String("xray", "", "")
	vpn := flags.String("vpn-url", "", "")
	vpnFile := flags.String("vpn-url-file", "", "")
	interval := flags.Duration("interval", monitor.DefaultInterval, "")
	staleAfter := flags.Duration("stale-after", 0, "")
	listen := flags.String("listen", webpanel.DefaultListen, "")
	origin := flags.String("public-origin", "", "")
	var trusted []string
	flags.Func("trusted-proxy", "", func(peer string) error {
		trusted = append(trusted, peer)
		return nil
	})
	err := flags.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprint(output, usage)
		return 0
	}
	encoder := json.NewEncoder(output)
	if err != nil || flags.NArg() != 0 || *stateDir == "" || strings.TrimSpace(*name) == "" ||
		*interval <= 0 || *staleAfter < 0 || (*staleAfter == 0 && *interval > math.MaxInt64/2) {
		return diagnostic(encoder, "invalid_arguments", 2)
	}
	target, err := status.ReadTarget(*vpn, *vpnFile, monitor.DefaultVPNURL)
	if err != nil {
		return diagnostic(encoder, "invalid_vpn_target", 2)
	}
	address, access, err := webpanel.ConfigureAccess(*listen, *origin, trusted)
	if err != nil {
		return diagnostic(encoder, err.Error(), 2)
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return diagnostic(encoder, "listen_failed", 1)
	}
	defer listener.Close()
	server := &http.Server{
		Handler: webpanel.NewHandler(*stateDir, status.Settings{
			Subscription: *name, Target: target, Interval: *interval, StaleAfter: *staleAfter,
		}, *xray, access),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      65 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	if encoder.Encode(map[string]string{"status": "listening", "address": "http://" + listener.Addr().String() + "/"}) != nil {
		return 1
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
		}
		cancel()
		err = <-done
	}
	if !errors.Is(err, http.ErrServerClosed) {
		return diagnostic(encoder, "serve_failed", 1)
	}
	return 0
}

func diagnostic(encoder *json.Encoder, category string, code int) int {
	_ = encoder.Encode(map[string]string{"status": "error", "error_category": category})
	return code
}
