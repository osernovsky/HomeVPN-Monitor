package subscription

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

const (
	// RefreshTimeout includes the 15 s download, 32 s local validation and
	// SQLite's write-lock timeout, with time remaining to return the result.
	RefreshTimeout        = 55 * time.Second
	compatibilityTimeout  = 32 * time.Second
	configTestTimeout     = 4 * time.Second
	concurrentConfigTests = 4
)

const (
	ErrXrayRequired  Error = "xray_path_required"
	ErrXrayMissing   Error = "xray_missing"
	ErrXrayHealth    Error = "xray_health"
	ErrXrayStart     Error = "xray_start"
	ErrXrayTemporary Error = "xray_temporary_files"
	ErrXrayAmbiguous Error = "xray_validation"
	ErrXrayTimeout   Error = "xray_validation_timeout"
	ErrXrayChanged   Error = "xray_changed"
)

type CompatibilityEngine interface {
	Health(context.Context) probe.Code
	Validate(context.Context, vless.Outbound) probe.Code
}

type Compatibility struct {
	Engine CompatibilityEngine
	// Verify checks that the binary used by the tests is still the selected
	// binary. A test fixture can supply an engine without this filesystem check.
	Verify func(context.Context) error
}

type CompatibilityResolver func(context.Context) (Compatibility, error)

func (i *Importer) WithCompatibility(resolve CompatibilityResolver) *Importer {
	copy := *i
	copy.resolve = resolve
	return &copy
}

type Qualification struct {
	Accepted       []Node   `json:"-"`
	RejectedParser []string `json:"-"`
	RejectedXray   []string `json:"-"`
}

// Qualify never runs a VPN probe. An uncertain result cancels the entire
// batch, including any workers already running their local tests.
func (i *Importer) Qualify(ctx context.Context, nodes []Node) (Qualification, error) {
	return i.qualify(ctx, nodes, false)
}

func (i *Importer) qualify(ctx context.Context, nodes []Node, checkAddress bool) (Qualification, error) {
	ctx, deadline := context.WithTimeout(ctx, compatibilityTimeout)
	defer deadline()
	if err := compatibilityContextError(ctx); err != nil {
		return Qualification{}, err
	}
	if i.resolve == nil {
		return Qualification{}, ErrXrayRequired
	}
	session, err := i.resolve(ctx)
	if ctxErr := compatibilityContextError(ctx); ctxErr != nil {
		return Qualification{}, ctxErr
	}
	if err != nil {
		return Qualification{}, err
	}
	if session.Engine == nil {
		return Qualification{}, ErrXrayRequired
	}
	healthCtx, endHealth := context.WithTimeout(ctx, configTestTimeout)
	code := session.Engine.Health(healthCtx)
	err = testFailure(healthCtx, code, ErrXrayHealth)
	endHealth()
	if err != nil {
		return Qualification{}, err
	}

	testCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var workers sync.WaitGroup
	var next atomic.Int64
	rejected := make([]bool, len(nodes))
	for range min(len(nodes), concurrentConfigTests) {
		workers.Go(func() {
			for testCtx.Err() == nil {
				at := int(next.Add(1)) - 1
				if at >= len(nodes) {
					return
				}
				node := nodes[at]
				if !node.Supported {
					continue
				}
				outbound, err := vless.Parse(node.URI)
				if err != nil {
					cancel(ErrXrayAmbiguous)
					return
				}
				runCtx, endRun := context.WithTimeout(testCtx, configTestTimeout)
				if checkAddress {
					if _, err := probe.ResolveVPN(runCtx, i.policy, outbound); err != nil {
						endRun()
						cancel(policyError(err))
						return
					}
				}
				code := session.Engine.Validate(runCtx, outbound)
				if code == probe.XrayConfig && runCtx.Err() == nil {
					rejected[at] = true
					endRun()
					continue
				}
				err = testFailure(runCtx, code, ErrXrayAmbiguous)
				endRun()
				if err != nil {
					cancel(err)
					return
				}
			}
		})
	}
	workers.Wait()
	if err := context.Cause(testCtx); err != nil {
		if ctxErr := compatibilityContextError(ctx); ctxErr != nil {
			return Qualification{}, ctxErr
		}
		return Qualification{}, err
	}
	if session.Verify != nil {
		err = session.Verify(ctx)
	}
	if ctxErr := compatibilityContextError(ctx); ctxErr != nil {
		return Qualification{}, ctxErr
	}
	if err != nil {
		return Qualification{}, err
	}
	var result Qualification
	for index, node := range nodes {
		switch {
		case !node.Supported:
			result.RejectedParser = append(result.RejectedParser, node.ID)
		case rejected[index]:
			result.RejectedXray = append(result.RejectedXray, node.ID)
		default:
			result.Accepted = append(result.Accepted, node)
		}
	}
	return result, nil
}

func compatibilityContextError(ctx context.Context) error {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return ErrCancelled
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return ErrXrayTimeout
	default:
		return nil
	}
}

func testFailure(ctx context.Context, code probe.Code, otherwise Error) error {
	if err := compatibilityContextError(ctx); err != nil {
		return err
	}
	switch code {
	case probe.OK:
		return nil
	case probe.XrayMissing:
		return ErrXrayMissing
	case probe.XrayStart:
		return ErrXrayStart
	case probe.Setup, probe.Cleanup:
		return ErrXrayTemporary
	case probe.Cancelled:
		return ErrCancelled
	case probe.Timeout:
		return ErrXrayTimeout
	default:
		return otherwise
	}
}
