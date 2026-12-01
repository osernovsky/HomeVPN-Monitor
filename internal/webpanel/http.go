// Package webpanel serves the private panel and its management API.
package webpanel

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/buildinfo"
	"github.com/osernovsky/HomeVPN-Monitor/internal/monitorconfig"
	"github.com/osernovsky/HomeVPN-Monitor/internal/status"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

const (
	DefaultListen       = "127.0.0.1:8080"
	snapshotTimeout     = 5 * time.Second
	concurrentSnapshots = 2
)

//go:embed assets/index.html assets/panel.css assets/panel.mjs assets/model.mjs assets/settings.mjs
var files embed.FS

type asset struct{ name, contentType string }

var assets = map[string]asset{
	"/":                    {"index.html", "text/html; charset=utf-8"},
	"/assets/panel.css":    {"panel.css", "text/css; charset=utf-8"},
	"/assets/panel.mjs":    {"panel.mjs", "text/javascript; charset=utf-8"},
	"/assets/model.mjs":    {"model.mjs", "text/javascript; charset=utf-8"},
	"/assets/settings.mjs": {"settings.mjs", "text/javascript; charset=utf-8"},
}

type handler struct {
	capture func(context.Context) (status.Snapshot, error)
	slots   chan struct{}
	manage  *management
	address netip.AddrPort
}

func NewHandler(stateDir string, settings status.Settings, xray string, address netip.AddrPort) http.Handler {
	importer := subscription.NewImporter().WithCompatibility(monitorconfig.XrayResolver(stateDir, xray))
	h := newHandler(stateDir, settings, importer)
	if address.IsValid() {
		h.address = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
	}
	return h
}

func newHandler(stateDir string, settings status.Settings, importer *subscription.Importer) *handler {
	manage := newManagement(stateDir, settings.Subscription, importer)
	return &handler{
		slots:  make(chan struct{}, concurrentSnapshots),
		manage: manage,
		capture: func(ctx context.Context) (status.Snapshot, error) {
			effective := manage.snapshotSettings(ctx, settings)
			reader, err := storage.OpenReader(ctx, stateDir)
			if err != nil {
				return status.Snapshot{}, err
			}
			defer reader.Close()
			return status.Capture(ctx, reader, effective, time.Now())
		},
	}
}

// ListenAddress accepts one concrete private or loopback address.
func ListenAddress(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip, ipErr := netip.ParseAddr(host)
	if err != nil || ipErr != nil || ip.Zone() != "" || !validPort(port) ||
		(!ip.Unmap().IsLoopback() && !ip.Unmap().IsPrivate()) {
		return "", errors.New("invalid_listen_address")
	}
	return net.JoinHostPort(ip.Unmap().String(), port), nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.Zone() == "" && address.Unmap().IsLoopback()
}

func validPort(port string) bool {
	_, err := strconv.ParseUint(port, 10, 16)
	return err == nil
}

func loopbackAuthority(authority string) bool {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		host = authority
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	} else if !validPort(port) {
		return false
	}
	return loopbackHost(host)
}

func (h *handler) localRequest(r *http.Request) bool {
	// Browsers must address this listener directly. A DNS name cannot acquire
	// access by resolving to the listener or sending forwarding headers.
	allowedHost := loopbackAuthority(r.Host)
	if h.address.IsValid() && !h.address.Addr().IsLoopback() {
		allowedHost = strings.EqualFold(r.Host, h.address.String())
		if h.address.Port() == 80 {
			allowedHost = allowedHost || strings.EqualFold(r.Host, strings.TrimSuffix(h.address.String(), ":80"))
		}
	}
	site := r.Header.Values("Sec-Fetch-Site")
	if !allowedHost || len(site) > 1 || (len(site) == 1 && strings.EqualFold(site[0], "cross-site")) {
		return false
	}
	origins := r.Header.Values("Origin")
	return len(origins) == 0 || (len(origins) == 1 && strings.EqualFold(origins[0], "http://"+r.Host))
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Cross-Origin-Resource-Policy", "same-origin")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	if !h.localRequest(r) {
		writeError(w, http.StatusForbidden, "forbidden_request")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if h.manage != nil && h.manage.route(w, r) {
		return
	}
	if hasBody(r) {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if r.URL.Path == "/api/snapshot" {
		if r.Method != http.MethodGet {
			header.Set("Allow", "GET")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		h.snapshot(w, r)
		return
	}
	entry, ok := assets[r.URL.Path]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		header.Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	data, err := files.ReadFile("assets/" + entry.name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "asset_unavailable")
		return
	}
	if entry.name == "index.html" {
		data = bytes.ReplaceAll(data, []byte("{{version}}"), []byte(html.EscapeString(buildinfo.Version())))
	}
	header.Set("Content-Type", entry.contentType)
	header.Set("Content-Length", strconv.Itoa(len(data)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func hasBody(r *http.Request) bool { return r.ContentLength != 0 || len(r.TransferEncoding) != 0 }

func (h *handler) snapshot(w http.ResponseWriter, r *http.Request) {
	// Bound concurrent reads. Slow clients do not keep a slot while sending JSON.
	select {
	case h.slots <- struct{}{}:
	default:
		writeError(w, http.StatusServiceUnavailable, "snapshot_busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), snapshotTimeout)
	snapshot, err := h.capture(ctx)
	cancel()
	<-h.slots
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, snapshotError(err))
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}

func snapshotError(err error) string {
	switch {
	case errors.Is(err, storage.ErrBusy):
		return "storage_busy"
	case errors.Is(err, storage.ErrDatabaseMissing):
		return "storage_missing"
	case errors.Is(err, storage.ErrNotFound):
		return "storage_not_found"
	case errors.Is(err, storage.ErrSchema):
		return "unsupported_storage_schema"
	case errors.Is(err, storage.ErrPermissions):
		return "unsafe_storage_permissions"
	case errors.Is(err, context.DeadlineExceeded):
		return "snapshot_timeout"
	default:
		return "snapshot_unavailable"
	}
}

type diagnostic struct {
	Status   string `json:"status"`
	Category string `json:"error_category"`
}

func writeError(w http.ResponseWriter, code int, category string) {
	writeJSON(w, code, diagnostic{Status: "error", Category: category})
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}
