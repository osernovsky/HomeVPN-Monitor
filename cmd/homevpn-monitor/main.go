package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/buildinfo"
	"github.com/osernovsky/HomeVPN-Monitor/internal/privateinput"
	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

const usage = `Usage: homevpn-monitor -vless-file FILE (-url HTTPS_URL | -url-file FILE) [-xray PATH] [-timeout 15s]

  -vless-file  Private file containing one VLESS URI, or - to read it from stdin.
  -url         Operator-approved HTTPS URL without credentials, query, or fragment.
  -url-file    Private file containing an approved HTTPS URL that may include a query.
  -xray        Xray executable (default: xray).
  -timeout     Probe timeout (default: 15s).
`

func main() {
	if buildinfo.PrintVersion(os.Args[1:], os.Stdout) {
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code := runCLI(ctx, os.Args[1:], os.Stdin, os.Stdout)
	stop()
	os.Exit(code)
}

func runCLI(ctx context.Context, args []string, input io.Reader, output io.Writer) int {
	flags := flag.NewFlagSet("homevpn-monitor", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	linkFile := flags.String("vless-file", "", "")
	target := flags.String("url", "", "")
	targetFile := flags.String("url-file", "", "")
	xray := flags.String("xray", "xray", "")
	timeout := flags.Duration("timeout", 15*time.Second, "")
	err := flags.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprint(output, usage)
		return 0
	}

	if err != nil || flags.NArg() != 0 || *linkFile == "" || *xray == "" || *timeout <= 0 ||
		(*target == "") == (*targetFile == "") {
		return writeResult(output, failure("invalid_arguments"), 2)
	}
	if *targetFile != "" {
		text, err := privateinput.ReadFile(*targetFile)
		if err != nil {
			return writeResult(output, failure("invalid_arguments"), 2)
		}
		*target = text
	}
	endpoint, err := url.Parse(*target)
	if err != nil || strings.ContainsAny(*target, "#\r\n") || endpoint.Scheme != "https" ||
		endpoint.Hostname() == "" || endpoint.User != nil ||
		(*targetFile == "" && (endpoint.RawQuery != "" || endpoint.ForceQuery)) {
		return writeResult(output, failure("invalid_arguments"), 2)
	}

	var uri string
	if *linkFile == "-" {
		uri, err = privateinput.Read(input)
	} else {
		uri, err = privateinput.ReadFile(*linkFile)
	}
	if err != nil {
		return writeResult(output, probeFailure(ctx, "invalid_vless"), 1)
	}
	outbound, err := vless.Parse(uri)
	if err == vless.ErrUnsupported {
		return writeResult(output, probeFailure(ctx, "unsupported_vless"), 1)
	}
	if err != nil {
		return writeResult(output, probeFailure(ctx, "invalid_vless"), 1)
	}
	probeCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	result := (probe.Engine{Binary: *xray}).VPN(probeCtx, outbound, endpoint, false)
	if result.Code == probe.OK {
		millis := result.Latency.Milliseconds()
		return writeResult(output, probeResult{Status: "ok", DurationMS: &millis}, 0)
	}
	category := string(result.Code)
	// Preserve the original single-probe CLI categories.
	switch result.Code {
	case probe.XrayMissing:
		category = string(probe.XrayStart)
	case probe.TLS:
		category = string(probe.HTTPSRequest)
	}
	return writeResult(output, failure(category), 1)
}

type probeResult struct {
	Status        string `json:"status"`
	DurationMS    *int64 `json:"duration_ms,omitempty"`
	ErrorCategory string `json:"error_category,omitempty"`
}

func failure(category string) probeResult {
	return probeResult{Status: "error", ErrorCategory: category}
}

func probeFailure(ctx context.Context, category string) probeResult {
	switch ctx.Err() {
	case context.Canceled:
		return failure(string(probe.Cancelled))
	case context.DeadlineExceeded:
		return failure(string(probe.Timeout))
	default:
		return failure(category)
	}
}

func writeResult(output io.Writer, result probeResult, code int) int {
	if err := json.NewEncoder(output).Encode(result); err != nil {
		return 1
	}
	return code
}
