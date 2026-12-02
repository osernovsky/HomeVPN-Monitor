package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/osernovsky/HomeVPN-Monitor/internal/outbound"
	"time"
)

const maxYouTubeRedirects = 2

func checkHTTPS(ctx context.Context, transport *http.Transport, target *url.URL, youtubeRedirects bool) Result {
	defer transport.CloseIdleConnections()
	if target == nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Opaque != "" {
		return Result{Code: Setup}
	}
	allowRedirects := youtubeRedirects && youtubeOrigin(target)
	destination := target
	started := time.Now()
	result := Result{}
	for redirects := 0; ; redirects++ {
		if ctx.Err() != nil {
			result.Code = requestError(ctx, ctx.Err())
			return result
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, destination.String(), nil)
		if err != nil {
			result.Code = Setup
			return result
		}
		result.Attempted = true
		response, err := transport.RoundTrip(request)
		if err != nil {
			result.Code = requestError(ctx, err)
			return result
		}
		elapsed := time.Since(started)
		// Close at headers. Following redirects ourselves prevents net/http
		// from reading redirect bodies or attaching a Referer header.
		response.Body.Close()
		if response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices {
			result.Latency = elapsed
			return result
		}
		if location := response.Header.Get("Location"); allowRedirects && location != "" && redirects < maxYouTubeRedirects && redirectStatus(response.StatusCode) {
			if next, err := destination.Parse(location); err == nil && youtubeOrigin(next) {
				destination = next
				continue
			}
		}
		result.Code = HTTPStatus
		return result
	}
}

func requestError(ctx context.Context, err error) Code {
	var networkError net.Error
	var certificate *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	switch {
	case errors.Is(err, outbound.ErrBlocked), errors.Is(err, outbound.ErrUnresolved):
		return addressError(err)
	case ctx.Err() == context.Canceled, errors.Is(err, context.Canceled):
		return Cancelled
	case ctx.Err() == context.DeadlineExceeded, errors.Is(err, context.DeadlineExceeded), errors.As(err, &networkError) && networkError.Timeout():
		return Timeout
	case errors.As(err, &certificate), errors.As(err, &record), errors.As(err, &alert):
		return TLS
	default:
		return HTTPSRequest
	}
}

func youtubeOrigin(endpoint *url.URL) bool {
	if endpoint.Scheme != "https" || endpoint.User != nil || endpoint.Opaque != "" || endpoint.Fragment != "" {
		return false
	}
	switch strings.ToLower(endpoint.Host) {
	case "youtube.com", "www.youtube.com", "youtube.com:443", "www.youtube.com:443":
		return true
	default:
		return false
	}
}

func redirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func addressError(err error) Code {
	switch {
	case errors.Is(err, context.Canceled):
		return Cancelled
	case errors.Is(err, outbound.ErrBlocked):
		return AddressBlocked
	default:
		return AddressUnresolved
	}
}
