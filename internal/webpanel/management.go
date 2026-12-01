package webpanel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/monitorconfig"
	"github.com/osernovsky/HomeVPN-Monitor/internal/status"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

const (
	settingsTimeout = 5 * time.Second
	importTimeout   = subscription.RefreshTimeout
	requestLimit    = 12 << 10
)

type management struct {
	dir, name string
	csrf      string
	importer  *subscription.Importer
	importing atomic.Bool

	mu   sync.Mutex
	last *monitorconfig.Settings
}

func newManagement(dir, name string, importer *subscription.Importer) *management {
	return &management{dir: dir, name: name, importer: importer, csrf: rand.Text()}
}

func (m *management) route(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path == "/api/settings" {
		if !allow(w, r, http.MethodGet) {
			return true
		}
		if hasBody(r) {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return true
		}
		m.settings(w, r)
		return true
	}
	var operate http.HandlerFunc
	switch r.URL.Path {
	case "/api/settings/subscription":
		operate = m.refreshSubscription
	case "/api/settings/monitoring":
		operate = m.saveSettings
	case "/api/nodes/copy":
		operate = m.copyNode
	default:
		return false
	}
	if !allow(w, r, http.MethodPost) {
		return true
	}
	// The handler has already checked any supplied Origin against its access
	// policy. A stateful operation also requires that header to be present.
	origins, tokens := r.Header.Values("Origin"), r.Header.Values("X-CSRF-Token")
	if len(origins) != 1 ||
		len(tokens) != 1 || subtle.ConstantTimeCompare([]byte(tokens[0]), []byte(m.csrf)) != 1 {
		writeError(w, http.StatusForbidden, "forbidden_request")
		return true
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || r.Header.Get("Content-Encoding") != "" {
		writeError(w, http.StatusUnsupportedMediaType, "json_required")
		return true
	}
	operate(w, r)
	return true
}

func allow(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
	return false
}

func readJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	if r.ContentLength > requestLimit {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		return false
	}
	body := http.MaxBytesReader(w, r.Body, requestLimit)
	defer body.Close()
	data, err := io.ReadAll(body)
	var size *http.MaxBytesError
	if errors.As(err, &size) {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		return false
	}
	data = bytes.TrimSpace(data)
	if err != nil || len(data) == 0 || data[0] != '{' {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) == nil && decoder.Decode(new(any)) == io.EOF {
		return true
	}
	writeError(w, http.StatusBadRequest, "invalid_request")
	return false
}

type settingsView struct {
	CSRFToken         string                   `json:"csrf_token"`
	Subscription      storage.SubscriptionInfo `json:"subscription"`
	SubscriptionError string                   `json:"subscription_error,omitempty"`
	Importing         bool                     `json:"importing"`
	Monitoring        monitoringView           `json:"monitoring"`
}

func (m *management) settings(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	view := settingsView{CSRFToken: m.csrf, Importing: m.importing.Load(), Monitoring: m.monitoring(ctx)}
	reader, err := storage.OpenReader(ctx, m.dir)
	if err == nil {
		view.Subscription, err = reader.SubscriptionInfo(ctx, m.name)
		reader.Close()
	}
	if err != nil && !errors.Is(err, storage.ErrDatabaseMissing) {
		view.SubscriptionError = snapshotError(err)
	}
	writeJSON(w, http.StatusOK, view)
}

type publicSettings struct {
	Revision        string  `json:"revision"`
	IntervalMinutes float64 `json:"interval_minutes"`
	Parallelism     int     `json:"parallelism"`
	TimeoutSeconds  float64 `json:"timeout_seconds"`
	ControlOrigin   string  `json:"control_origin"`
	VPNOrigin       string  `json:"vpn_origin"`
}

type monitoringView struct {
	State         string          `json:"state"`
	Saved         *publicSettings `json:"saved"`
	Applied       *publicSettings `json:"applied"`
	ErrorCategory string          `json:"error_category,omitempty"`
}

func public(revision string, s monitorconfig.Settings) *publicSettings {
	return &publicSettings{
		Revision: revision, IntervalMinutes: s.Interval.Minutes(), Parallelism: s.Parallelism, TimeoutSeconds: s.Timeout.Seconds(),
		ControlOrigin: monitorconfig.Origin(s.ControlURL), VPNOrigin: monitorconfig.Origin(s.VPNURL),
	}
}

func (m *management) confirmed(ctx context.Context) (monitorconfig.Confirmation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.confirmLocked(ctx)
}

func (m *management) confirmLocked(ctx context.Context) (monitorconfig.Confirmation, error) {
	live, err := monitorconfig.Live(ctx, m.dir, m.name)
	if err == nil {
		m.last = &live.Settings
	}
	return live, err
}

// Fall back to the last observed settings if the watcher disappears. A
// pending saved revision is never a source of numeric snapshot settings.
func (m *management) snapshotSettings(ctx context.Context, fallback status.Settings) status.Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, _ = m.confirmLocked(ctx)
	if m.last != nil {
		fallback.Interval, fallback.Target = m.last.Interval, m.last.VPNURL
	}
	return fallback
}

func (m *management) monitoring(ctx context.Context) monitoringView {
	view := monitoringView{State: "unknown"}
	saved, err := monitorconfig.Load(m.dir)
	if err == nil {
		view.Saved = public(saved.Revision, saved.Settings)
	} else if !errors.Is(err, monitorconfig.ErrMissing) {
		view.State, view.ErrorCategory = "error", configCategory(err)
	}
	applied, liveErr := m.confirmed(ctx)
	if liveErr != nil {
		return view
	}
	view.Applied = public(applied.Revision, applied.Settings)
	if view.State == "error" {
		return view
	}
	switch {
	case applied.ReloadError != "":
		view.State, view.ErrorCategory = "error", configCategory(applied.ReloadError)
	case saved.Revision != applied.Revision:
		view.State = "pending"
	default:
		view.State = "applied"
	}
	return view
}

type settingsRequest struct {
	Revision        *string `json:"revision"`
	IntervalMinutes float64 `json:"interval_minutes"`
	Parallelism     int     `json:"parallelism"`
	TimeoutSeconds  float64 `json:"timeout_seconds"`
	ControlURL      string  `json:"control_url"`
	VPNURL          string  `json:"vpn_url"`
}

func (in settingsRequest) valid() bool {
	return in.Revision != nil && (*in.Revision == "" || monitorconfig.ValidRevision(*in.Revision)) &&
		len(in.ControlURL) <= monitorconfig.MaxURLBytes && len(in.VPNURL) <= monitorconfig.MaxURLBytes &&
		in.IntervalMinutes >= monitorconfig.MinInterval.Minutes() && in.IntervalMinutes <= monitorconfig.MaxInterval.Minutes() &&
		in.TimeoutSeconds >= monitorconfig.MinTimeout.Seconds() && in.TimeoutSeconds <= monitorconfig.MaxTimeout.Seconds() &&
		in.Parallelism >= 1 && in.Parallelism <= monitorconfig.MaxParallelism
}

func (m *management) saveSettings(w http.ResponseWriter, r *http.Request) {
	var in settingsRequest
	if !readJSON(w, r, &in) {
		return
	}
	if !in.valid() {
		writeError(w, http.StatusBadRequest, "config_invalid")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	current, err := monitorconfig.Load(m.dir)
	if err != nil && !errors.Is(err, monitorconfig.ErrMissing) {
		writeConfigError(w, err)
		return
	}
	if current.Revision != *in.Revision {
		writeConfigError(w, monitorconfig.ErrConflict)
		return
	}
	base := current.Settings
	if err != nil {
		confirmed, _ := m.confirmed(ctx)
		base = confirmed.Settings
	}
	if in.ControlURL != "" {
		base.ControlURL = strings.TrimSpace(in.ControlURL)
	}
	if in.VPNURL != "" {
		base.VPNURL = strings.TrimSpace(in.VPNURL)
	}
	base.Interval = time.Duration(math.Round(in.IntervalMinutes * float64(time.Minute)))
	base.Parallelism = in.Parallelism
	base.Timeout = time.Duration(math.Round(in.TimeoutSeconds * float64(time.Second)))
	if _, err := monitorconfig.Save(m.dir, *in.Revision, base); err != nil {
		writeConfigError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, m.monitoring(ctx))
}

func configCategory(err error) string {
	switch err {
	case monitorconfig.ErrMissing, monitorconfig.ErrInvalid, monitorconfig.ErrPermissions, monitorconfig.ErrIO,
		monitorconfig.ErrConflict, monitorconfig.ErrBusy:
		return err.Error()
	default:
		return "config_io"
	}
}

func writeConfigError(w http.ResponseWriter, err error) {
	code := http.StatusServiceUnavailable
	switch err {
	case monitorconfig.ErrInvalid:
		code = http.StatusBadRequest
	case monitorconfig.ErrConflict, monitorconfig.ErrBusy:
		code = http.StatusConflict
	}
	writeError(w, code, configCategory(err))
}

func (m *management) refreshSubscription(w http.ResponseWriter, r *http.Request) {
	var in struct {
		URL *string `json:"url"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	var source string
	if in.URL != nil {
		source = strings.TrimSpace(*in.URL)
		if _, err := storage.NormalizeTarget(source); err != nil || len(source) > monitorconfig.MaxURLBytes {
			writeError(w, http.StatusBadRequest, "invalid_url")
			return
		}
	}
	if !m.importing.CompareAndSwap(false, true) {
		writeError(w, http.StatusConflict, "import_in_progress")
		return
	}
	defer m.importing.Store(false)
	ctx, cancel := context.WithTimeout(r.Context(), importTimeout)
	defer cancel()
	store, err := storage.Open(ctx, m.dir)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, storage.ImportCategory(err))
		return
	}
	defer store.Close()
	report, err := store.RefreshSubscription(ctx, m.name, source, m.importer)
	counts := storage.SummarizeImport(report)
	if err != nil {
		code := http.StatusUnprocessableEntity
		switch {
		case errors.Is(err, storage.ErrStale), errors.Is(err, storage.ErrMigration):
			code = http.StatusConflict
		case errors.Is(err, storage.ErrSource), errors.Is(err, subscription.ErrURL):
			code = http.StatusBadRequest
		case errors.Is(err, subscription.ErrXrayRequired), errors.Is(err, subscription.ErrXrayMissing),
			errors.Is(err, subscription.ErrXrayHealth), errors.Is(err, subscription.ErrXrayStart),
			errors.Is(err, subscription.ErrXrayTemporary), errors.Is(err, subscription.ErrXrayAmbiguous),
			errors.Is(err, subscription.ErrXrayTimeout), errors.Is(err, subscription.ErrXrayChanged):
			code = http.StatusServiceUnavailable
		}
		writeJSON(w, code, struct {
			Status   string               `json:"status"`
			Category string               `json:"error_category"`
			Counts   storage.ImportCounts `json:"counts"`
		}{"error", storage.ImportCategory(err), counts})
		return
	}
	writeJSON(w, http.StatusOK, counts)
}

func (m *management) copyNode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.ID == "" || len(in.ID) > 128 {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	reader, err := storage.OpenReader(ctx, m.dir)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, snapshotError(err))
		return
	}
	defer reader.Close()
	uri, err := reader.ActiveURI(ctx, m.name, in.ID)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "node_not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, snapshotError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"uri": uri})
}
