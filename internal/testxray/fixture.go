// Package testxray supplies a synthetic compatibility engine for tests that
// exercise their caller rather than the Xray executable.
package testxray

import (
	"context"
	"crypto/x509"

	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
	"github.com/osernovsky/HomeVPN-Monitor/internal/testnet"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

type Engine struct {
	Check func(context.Context, vless.Outbound) probe.Code
}

func (Engine) Health(context.Context) probe.Code { return probe.OK }

func (e Engine) Validate(ctx context.Context, out vless.Outbound) probe.Code {
	if e.Check != nil {
		return e.Check(ctx, out)
	}
	return probe.OK
}

func (e Engine) Resolve(context.Context) (subscription.Compatibility, error) {
	return subscription.Compatibility{Engine: e}, nil
}

func Importer(roots *x509.CertPool) *subscription.Importer {
	return subscription.NewImporterWithRoots(roots).WithAddressPolicy(testnet.Policy()).WithCompatibility(Engine{}.Resolve)
}
