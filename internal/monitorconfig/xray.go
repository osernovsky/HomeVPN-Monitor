package monitorconfig

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

func ConfiguredXray(flag string) string {
	if flag != "" {
		return flag
	}
	return os.Getenv("HOMEVPN_XRAY")
}

// XrayResolver uses the state directory's live watcher as the authority.
// Offline commands require the operator's shared path explicitly.
func XrayResolver(dir, flag string) subscription.CompatibilityResolver {
	configured := ConfiguredXray(flag)
	resolve := func(ctx context.Context) (probe.BinaryIdentity, error) {
		selected := configured
		if dir != "" {
			confirmed, err := readConfirmation(ctx, dir)
			switch {
			case err == nil:
				if !filepath.IsAbs(confirmed.XrayPath) {
					return probe.BinaryIdentity{}, subscription.ErrXrayChanged
				}
				selected = confirmed.XrayPath
			case !errors.Is(err, ErrMissing):
				return probe.BinaryIdentity{}, subscription.ErrXrayChanged
			default:
				if err := checkLegacyWatcher(dir); err != nil {
					return probe.BinaryIdentity{}, subscription.ErrXrayChanged
				}
			}
		}
		if selected == "" {
			return probe.BinaryIdentity{}, subscription.ErrXrayRequired
		}
		identity, code := probe.Identify(ctx, selected)
		switch code {
		case probe.OK:
		case probe.XrayMissing:
			return probe.BinaryIdentity{}, subscription.ErrXrayMissing
		case probe.XrayStart:
			return probe.BinaryIdentity{}, subscription.ErrXrayStart
		default:
			return probe.BinaryIdentity{}, subscription.ErrXrayAmbiguous
		}
		if configured != "" && selected != configured {
			absolute, code := probe.Executable(configured)
			if code != probe.OK {
				return probe.BinaryIdentity{}, subscription.ErrXrayChanged
			}
			physicalPath, err := filepath.EvalSymlinks(absolute)
			if err != nil || physicalPath != identity.Path {
				return probe.BinaryIdentity{}, subscription.ErrXrayChanged
			}
		}
		return identity, nil
	}
	return func(ctx context.Context) (subscription.Compatibility, error) {
		identity, err := resolve(ctx)
		if err != nil {
			return subscription.Compatibility{}, err
		}
		return subscription.Compatibility{
			Engine: probe.Engine{Binary: identity.Path},
			Verify: func(ctx context.Context) error {
				after, err := resolve(ctx)
				if err != nil || after != identity {
					return subscription.ErrXrayChanged
				}
				return nil
			},
		}, nil
	}
}
