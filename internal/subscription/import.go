// Package subscription loads a VLESS subscription and prepares an atomic refresh.
package subscription

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/outbound"
)

const (
	defaultTimeout = 15 * time.Second
	maxBodyBytes   = 4 << 20
	maxRedirects   = 3
)

// Error is a fixed category suitable for logs and user-facing diagnostics.
type Error string

func (e Error) Error() string { return string(e) }

const (
	ErrURL               Error = "invalid_url"
	ErrTimeout           Error = "timeout"
	ErrCancelled         Error = "cancelled"
	ErrTLS               Error = "tls"
	ErrNetwork           Error = "network"
	ErrRedirect          Error = "redirect"
	ErrHTTP              Error = "http_status"
	ErrTooLarge          Error = "response_too_large"
	ErrFormat            Error = "invalid_format"
	ErrEmpty             Error = "empty_response"
	ErrInvalid           Error = "invalid_entries"
	ErrNoUsable          Error = "no_usable_vless"
	ErrAddressBlocked    Error = "address_blocked"
	ErrAddressUnresolved Error = "address_unresolved"
)

type Importer struct {
	client   *http.Client
	timeout  time.Duration
	maxBytes int64
	resolve  CompatibilityResolver
	policy   outbound.Policy
}

func NewImporter() *Importer {
	return NewImporterWithRoots(nil)
}

// NewImporterWithRoots uses the given certificate roots, or the system roots
// when roots is nil. All requests still verify the peer and its hostname.
func NewImporterWithRoots(roots *x509.CertPool) *Importer {
	return newImporter(roots, defaultTimeout, maxBodyBytes)
}

func newImporter(roots *x509.CertPool, timeout time.Duration, maxBytes int64) *Importer {
	policy := outbound.Policy{}
	transport := &http.Transport{
		DialContext:       policy.DialContext,
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}
	return &Importer{
		client:   &http.Client{Transport: transport, CheckRedirect: checkRedirect},
		timeout:  timeout,
		maxBytes: maxBytes,
		policy:   policy,
	}
}

// WithAddressPolicy selects an explicit connection policy for an isolated fixture.
func (i *Importer) WithAddressPolicy(policy outbound.Policy) *Importer {
	copy := *i
	copy.policy = policy
	transport := i.client.Transport.(*http.Transport).Clone()
	transport.DialContext = policy.DialContext
	client := *i.client
	client.Transport = transport
	copy.client = &client
	return &copy
}

// Refresh keeps previous intact on any error. A caller can apply the proposed
// snapshot and plan together after a successful refresh.
func (i *Importer) Refresh(ctx context.Context, source string, previous Snapshot) (Result, error) {
	result := Result{Snapshot: previous}
	body, err := i.fetch(ctx, source)
	if err != nil {
		return result, err
	}
	nodes, report, err := parse(body)
	result.Report = report
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, fetchError(err)
	}
	qualified, err := i.qualify(ctx, nodes, true)
	if err != nil {
		return result, err
	}
	result.Report.Compatible = len(qualified.Accepted)
	result.Report.ParserRejected = len(qualified.RejectedParser)
	result.Report.XrayRejected = len(qualified.RejectedXray)
	result.Report.Unsupported = result.Report.ParserRejected + result.Report.XrayRejected
	result.Report.Uncommitted = result.Report.Compatible
	if len(qualified.Accepted) == 0 {
		return result, ErrNoUsable
	}
	result.Snapshot, result.Plan = reconcile(previous, qualified)
	result.Report.Changes = result.Plan.counts()
	return result, nil
}

func (i *Importer) fetch(ctx context.Context, source string) ([]byte, error) {
	endpoint, err := url.Parse(source)
	if err != nil || !validHTTPS(endpoint) || strings.Contains(source, "#") {
		return nil, ErrURL
	}
	ctx, cancel := context.WithTimeout(ctx, i.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, ErrURL
	}
	req.Header.Set("Accept", "text/plain, application/octet-stream")
	req.Header.Set("User-Agent", "HomeVPN-Monitor/0.2 (v2rayN-compatible)")

	response, err := i.client.Do(req)
	if err != nil {
		return nil, fetchError(err)
	}
	defer response.Body.Close()
	if err := ctx.Err(); err != nil {
		return nil, fetchError(err)
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return nil, ErrHTTP
	}
	if response.ContentLength > i.maxBytes {
		return nil, ErrTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, i.maxBytes+1))
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fetchError(ctxErr)
	}
	if err != nil {
		return nil, fetchError(err)
	}
	if int64(len(body)) > i.maxBytes {
		return nil, ErrTooLarge
	}
	return body, nil
}

func validHTTPS(u *url.URL) bool {
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == ""
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	first := via[0].URL
	if len(via) > maxRedirects || !validHTTPS(req.URL) ||
		!strings.EqualFold(req.URL.Hostname(), first.Hostname()) || httpsPort(req.URL) != httpsPort(first) {
		return ErrRedirect
	}
	req.Header.Del("Referer")
	return nil
}

func httpsPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	return "443"
}

func fetchError(err error) error {
	var tlsVerification *tls.CertificateVerificationError
	var tlsRecord tls.RecordHeaderError
	var netErr net.Error
	switch {
	case errors.Is(err, outbound.ErrBlocked), errors.Is(err, outbound.ErrUnresolved):
		return policyError(err)
	case errors.Is(err, ErrRedirect):
		return ErrRedirect
	case errors.Is(err, context.Canceled):
		return ErrCancelled
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return ErrTimeout
	case errors.As(err, &tlsVerification), errors.As(err, &tlsRecord):
		return ErrTLS
	default:
		return ErrNetwork
	}
}

func policyError(err error) Error {
	switch {
	case errors.Is(err, context.Canceled):
		return ErrCancelled
	case errors.Is(err, outbound.ErrBlocked):
		return ErrAddressBlocked
	default:
		return ErrAddressUnresolved
	}
}
