// Package probe runs header-only HTTPS checks directly or through one Xray outbound.
package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/outbound"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

// Code is a fixed category safe to include in a diagnostic report.
type Code string

const (
	OK                Code = ""
	Timeout           Code = "timeout"
	Cancelled         Code = "cancelled"
	HTTPSRequest      Code = "https_request"
	TLS               Code = "tls"
	HTTPStatus        Code = "http_status"
	Setup             Code = "setup"
	Cleanup           Code = "cleanup"
	XrayMissing       Code = "xray_missing"
	XrayConfig        Code = "xray_config"
	XrayValidation    Code = "xray_validation"
	XrayStart         Code = "xray_start"
	AddressBlocked    Code = "address_blocked"
	AddressUnresolved Code = "address_unresolved"
)

type Result struct {
	Code      Code
	Latency   time.Duration
	Attempted bool // An HTTPS request has been started.
}

type Engine struct {
	Binary string
	Policy outbound.Policy
	Roots  *x509.CertPool // nil uses the system certificate roots.
}

// Health asks the installed Xray to build a known-good VLESS/SOCKS config
// locally. The fixture points to loopback and Xray's test mode never dials it.
func (e Engine) Health(ctx context.Context) Code {
	known := vless.Outbound{
		Protocol:       "vless",
		Settings:       vless.Settings{Address: loopback, Port: 1, ID: "homevpn-local-health-check", Encryption: "none"},
		StreamSettings: map[string]any{"network": "raw", "security": "none"},
	}
	if code := e.Validate(ctx, known); code != XrayConfig {
		return code
	}
	return XrayValidation
}

// Validate checks compatibility with the current binary before a node is
// queued for networking. Exit 23 also covers errors opening the generated file
// and creating the server. Only a definite outbound build error rejects a node.
func (e Engine) Validate(ctx context.Context, outbound vless.Outbound) (code Code) {
	if err := checkVPNOptions(outbound); err != nil {
		return addressError(err)
	}
	if ctx.Err() != nil {
		return validationInterrupted(ctx)
	}
	dir, err := os.MkdirTemp("", "homevpn-validate-")
	if err != nil {
		return Setup
	}
	defer func() {
		if os.RemoveAll(dir) != nil {
			code = Cleanup
		}
	}()
	// Test mode never starts the SOCKS listener, so no port reservation is needed.
	config, err := writeClientConfig(dir, outbound, socksProxy{port: 12345, password: "validation-only"})
	if err != nil {
		return Setup
	}
	command, code := xrayCommand(ctx, e.Binary, config, true)
	if code != OK {
		return code
	}
	output := &validationOutput{}
	command.Stdout = output
	command.WaitDelay = 500 * time.Millisecond
	if err := command.Start(); err != nil {
		if ctx.Err() != nil {
			return validationInterrupted(ctx)
		}
		return XrayStart
	}
	err = command.Wait()
	if ctx.Err() != nil {
		return validationInterrupted(ctx)
	}
	if err == nil && output.completed() {
		return OK
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 23 && output.rejectsOutbound() {
		return XrayConfig
	}
	return XrayValidation
}

func validationInterrupted(ctx context.Context) Code {
	if ctx.Err() == context.DeadlineExceeded {
		return Timeout
	}
	return Cancelled
}

// Only consume the small test-mode status output in memory. Never include it in
// diagnostics, as a config error can quote connection parameters.
type validationOutput struct {
	buffer    bytes.Buffer
	truncated bool
}

func (o *validationOutput) Write(p []byte) (int, error) {
	const limit = 16 << 10
	size := len(p)
	if space := limit - o.buffer.Len(); len(p) > space {
		p = p[:space]
		o.truncated = true
	}
	_, _ = o.buffer.Write(p)
	return size, nil
}

func (o *validationOutput) completed() bool {
	if o.truncated {
		return false
	}
	// Xray's asynchronous logger can write after the test status line.
	for line := range strings.SplitSeq(o.buffer.String(), "\n") {
		if line == "Configuration OK." {
			return true
		}
	}
	return false
}

func (o *validationOutput) rejectsOutbound() bool {
	if o.truncated {
		return false
	}
	for line := range strings.SplitSeq(o.buffer.String(), "\n") {
		if strings.HasPrefix(line, "Failed to start: main: failed to load config files:") &&
			strings.Contains(line, " > infra/conf: failed to build outbound config with tag ") {
			return true
		}
	}
	return false
}

// VPN uses one password-protected SOCKS listener and one VLESS outbound.
// The caller's deadline applies to setup, the request, and any redirects.
func (e Engine) VPN(ctx context.Context, node vless.Outbound, target *url.URL, youtubeRedirects bool) (result Result) {
	if ctx.Err() != nil {
		return Result{Code: cancelledOr(ctx, XrayStart)}
	}
	if target != nil && !e.Policy.RemoteTarget(target.Hostname()) {
		return Result{Code: AddressBlocked}
	}
	address, err := ResolveVPN(ctx, e.Policy, node)
	if err != nil {
		return Result{Code: addressError(err)}
	}
	node = pinOutbound(node, address)
	dir, err := os.MkdirTemp("", "homevpn-probe-")
	if err != nil {
		return Result{Code: Setup}
	}
	defer func() {
		if os.RemoveAll(dir) != nil {
			result = Result{Code: Cleanup, Attempted: result.Attempted}
		}
	}()
	proxy, err := newSOCKSProxy()
	if err != nil {
		return Result{Code: Setup}
	}
	config, err := writeClientConfig(dir, node, proxy)
	if err != nil {
		return Result{Code: Setup}
	}
	if ctx.Err() != nil {
		return Result{Code: cancelledOr(ctx, XrayStart)}
	}
	// Stop and reap Xray after the request. Killing it automatically at the
	// deadline would make a network timeout look like an unexpected engine exit.
	process, code := startXray(context.WithoutCancel(ctx), e.Binary, config)
	if code != OK {
		return Result{Code: code}
	}
	defer process.stop()
	if !proxy.waitReady(ctx, process.done) {
		return Result{Code: cancelledOr(ctx, XrayStart)}
	}

	requestCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-process.done:
			cancel()
		case <-requestCtx.Done():
		}
	}()
	result = checkHTTPS(requestCtx, newSOCKSTransport(proxy, e.Roots), target, youtubeRedirects)
	if result.Code != OK && ctx.Err() != context.Canceled {
		select {
		case <-process.done:
			return Result{Code: XrayStart, Attempted: result.Attempted}
		default:
		}
		// A closed tunnel can report EOF before Wait observes the child's
		// exit. Confirm the local proxy still answers before recording it as
		// a VPN request error. This check never contacts the VPN endpoint.
		if result.Code == HTTPSRequest && ctx.Err() == nil && !proxy.acceptsCredentials(ctx) {
			return Result{Code: cancelledOr(ctx, XrayStart), Attempted: result.Attempted}
		}
	}
	return result
}

// Direct bypasses both Xray and environment-defined HTTP(S) proxies.
func Direct(ctx context.Context, target *url.URL, roots *x509.CertPool) Result {
	transport := newTransport(roots)
	transport.DialContext = (outbound.Policy{}).DialContext
	return checkHTTPS(ctx, transport, target, false)
}

func cancelledOr(ctx context.Context, code Code) Code {
	if ctx.Err() == context.Canceled {
		return Cancelled
	}
	return code
}

func newTransport(roots *x509.CertPool) *http.Transport {
	return &http.Transport{
		DisableKeepAlives:  true,
		DisableCompression: true,
		TLSClientConfig:    &tls.Config{RootCAs: roots},
	}
}

func newSOCKSTransport(proxy socksProxy, roots *x509.CertPool) *http.Transport {
	proxyURL := &url.URL{Scheme: "socks5h", Host: proxy.address(), User: url.UserPassword(socksUser, proxy.password)}
	dialer := &net.Dialer{}
	transport := newTransport(roots)
	transport.Proxy = http.ProxyURL(proxyURL)
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		// Reject any destination other than the authenticated loopback SOCKS listener.
		if address != proxyURL.Host {
			return nil, errors.New("unexpected proxy address")
		}
		return dialer.DialContext(ctx, network, address)
	}
	return transport
}
