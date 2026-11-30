package status

import (
	"net/url"

	"github.com/osernovsky/HomeVPN-Monitor/internal/privateinput"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
)

// ReadTarget selects a VPN target for local consumers of the status snapshot.
// Keep query parameters out of process arguments by requiring a private file.
func ReadTarget(raw, path, fallback string) (string, error) {
	if path != "" {
		if raw != "" {
			return "", ErrSettings
		}
		text, err := privateinput.ReadFile(path)
		if err != nil {
			return "", err
		}
		return storage.NormalizeTarget(text)
	}
	if raw == "" {
		return fallback, nil
	}
	target, err := url.Parse(raw)
	if err != nil || target.RawQuery != "" || target.ForceQuery {
		return "", ErrSettings
	}
	return storage.NormalizeTarget(raw)
}
