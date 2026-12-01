// Package monitorconfig stores editable settings and confirms which revision
// a live watcher has applied. Subscription URLs remain in SQLite.
package monitorconfig

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/osernovsky/HomeVPN-Monitor/internal/privateinput"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
)

const (
	Version        = 1
	MinInterval    = time.Minute
	MaxInterval    = time.Hour
	MaxParallelism = 16
	MinTimeout     = time.Second
	MaxTimeout     = 120 * time.Second
	MaxURLBytes    = 2048
	fileName       = "monitor-settings.json"
	// A target seeded from a CLI file may be longer than a web input. URL
	// escaping can expand its bytes threefold. Leave room for both targets
	// and JSON escaping so an unchanged legacy target can be kept.
	maxStoredURLBytes = 3 * privateinput.MaxSize
	maxDocumentSize   = 1 << 20
)

type Error string

func (e Error) Error() string { return string(e) }

const (
	ErrMissing     Error = "config_missing"
	ErrInvalid     Error = "config_invalid"
	ErrPermissions Error = "config_permissions"
	ErrIO          Error = "config_io"
	ErrConflict    Error = "config_conflict"
	ErrBusy        Error = "config_busy"
	ErrWatcher     Error = "watcher_unconfirmed"
)

type Settings struct {
	Interval    time.Duration `json:"interval_ns"`
	Parallelism int           `json:"parallelism"`
	Timeout     time.Duration `json:"timeout_ns"`
	ControlURL  string        `json:"control_url"`
	VPNURL      string        `json:"vpn_url"`
}

type Document struct {
	Version  int      `json:"version"`
	Revision string   `json:"revision"`
	Settings Settings `json:"settings"`
}

func normalize(settings Settings) (Settings, error) {
	if settings.Interval < MinInterval || settings.Interval > MaxInterval ||
		settings.Parallelism < 1 || settings.Parallelism > MaxParallelism ||
		settings.Timeout < MinTimeout || settings.Timeout > MaxTimeout {
		return Settings{}, ErrInvalid
	}
	control, err := normalizeTarget(settings.ControlURL)
	if err != nil {
		return Settings{}, err
	}
	vpn, err := normalizeTarget(settings.VPNURL)
	if err != nil {
		return Settings{}, err
	}
	settings.ControlURL, settings.VPNURL = control, vpn
	return settings, nil
}

func normalizeTarget(raw string) (string, error) {
	if len(raw) > maxStoredURLBytes || strings.IndexFunc(raw, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return "", ErrInvalid
	}
	value, err := storage.NormalizeTarget(raw)
	if err != nil || len(value) > maxStoredURLBytes {
		return "", ErrInvalid
	}
	return value, nil
}

// Origin is suitable for the browser even when the path or query is private.
func Origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme != "https" {
		return ""
	}
	return (&url.URL{Scheme: "https", Host: u.Host, Path: "/"}).String()
}

func ValidRevision(value string) bool {
	if len(value) != 32 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && value == strings.ToLower(value)
}

func Load(dir string) (Document, error) {
	if err := privateDirectory(dir); err != nil {
		return Document{}, err
	}
	file, err := privateFile(filepath.Join(dir, fileName), syscall.O_RDONLY)
	if err != nil {
		return Document{}, err
	}
	defer file.Close()

	var doc Document
	if !decode(file, &doc) || doc.Version != Version || !ValidRevision(doc.Revision) {
		return Document{}, ErrInvalid
	}
	doc.Settings, err = normalize(doc.Settings)
	if err != nil {
		return Document{}, err
	}
	return doc, nil
}

// Save is a compare-and-swap shared by all writer processes. Readers see the
// old or new complete file and do not have to take the writer lock.
func Save(dir, expected string, settings Settings) (Document, error) {
	normalized, err := normalize(settings)
	if err != nil {
		return Document{}, err
	}
	lock, err := acquire(dir, "monitor-settings.lock")
	if err != nil {
		return Document{}, err
	}
	defer lock.Close()

	current, err := Load(dir)
	if err != nil && err != ErrMissing {
		return Document{}, err
	}
	if current.Revision != expected {
		return Document{}, ErrConflict
	}
	if current.Settings == normalized {
		return current, nil
	}
	var revision [16]byte
	if _, err := rand.Read(revision[:]); err != nil {
		return Document{}, ErrIO
	}
	doc := Document{Version: Version, Revision: hex.EncodeToString(revision[:]), Settings: normalized}
	if err := replace(dir, doc); err != nil {
		return Document{}, err
	}
	return doc, nil
}

func replace(dir string, doc Document) error {
	parent, err := os.Open(dir)
	if err != nil {
		return ErrIO
	}
	defer parent.Close()
	file, err := os.CreateTemp(dir, ".monitor-settings-")
	if err != nil {
		return ErrIO
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := encode(file, doc); err != nil || file.Sync() != nil || file.Close() != nil {
		return ErrIO
	}
	if err := os.Rename(file.Name(), filepath.Join(dir, fileName)); err != nil {
		return ErrIO
	}
	// The rename is the commit point. A directory sync improves crash
	// durability without reporting a committed revision as a failed save.
	_ = parent.Sync()
	return nil
}

func encode(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(value)
}

func decode(reader io.Reader, value any) bool {
	data, err := io.ReadAll(io.LimitReader(reader, maxDocumentSize+1))
	if err != nil || len(data) > maxDocumentSize {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value) == nil && decoder.Decode(new(any)) == io.EOF
}

func privateDirectory(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return ErrMissing
	}
	if err != nil || info.Mode() != os.ModeDir|0o700 || !owned(info) {
		return ErrPermissions
	}
	return nil
}

func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func privateFile(path string, flags int) (*os.File, error) {
	fd, err := syscall.Open(path, flags|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, ErrMissing
	case err != nil:
		return nil, ErrPermissions
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil || info.Mode() != 0o600 || !owned(info) {
		file.Close()
		return nil, ErrPermissions
	}
	return file, nil
}

func acquire(dir, name string) (*os.File, error) {
	if err := privateDirectory(dir); err != nil {
		return nil, err
	}
	file, err := privateFile(filepath.Join(dir, name), syscall.O_WRONLY|syscall.O_CREAT)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrBusy
		}
		return nil, ErrIO
	}
	return file, nil
}
