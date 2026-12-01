package monitor

import (
	"context"
	"errors"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

func (m *Monitor) cycle(ctx context.Context) (summary Summary, runErr Error) {
	started := m.now()
	summary.Status = "complete"
	defer func() {
		summary.DurationMS = m.now().Sub(started).Milliseconds()
		summary.Skipped = summary.Active - summary.Success - summary.Failure - summary.Unsupported - summary.Cancelled - summary.Infrastructure
		if runErr != "" {
			summary.Status = "error"
			summary.add(string(runErr))
		} else if ctx.Err() != nil {
			summary.Status = "cancelled"
		}
	}()
	pruned, err := m.store.PruneChecks(ctx, started)
	if err != nil {
		if ctx.Err() != nil {
			return summary, ""
		}
		return summary, ErrPrune
	}
	summary.Pruned = pruned
	summary.ControlError = m.checkControl(ctx)
	if ctx.Err() != nil {
		return summary, ""
	}
	var coreIssue probe.Code
	if summary.ControlError == probe.OK {
		checkCtx, cancel := context.WithTimeout(ctx, m.settings.Timeout)
		coreIssue = m.engine.Health(checkCtx)
		cancel()
	}
	if ctx.Err() != nil {
		return summary, ""
	}
	nodes, err := m.store.ActiveNodes(ctx, m.settings.Subscription)
	if err != nil {
		switch {
		case ctx.Err() != nil:
			return summary, ""
		case errors.Is(err, storage.ErrNotFound):
			return summary, ErrSubscription
		default:
			return summary, ErrNodes
		}
	}
	summary.Active = len(nodes)
	if summary.ControlError != probe.OK {
		summary.Status = "skipped"
		summary.add(string(storage.CategoryControl))
		return summary, ""
	}
	if coreIssue != probe.OK {
		summary.Status = "skipped"
		summary.add(string(coreIssue))
		return summary, ""
	}
	queue, errCode := m.prepare(ctx, nodes, &summary)
	if errCode != "" {
		return summary, errCode
	}
	runErr = m.poll(ctx, queue, &summary)
	return summary, runErr
}

func (m *Monitor) checkControl(ctx context.Context) probe.Code {
	checkCtx, cancel := context.WithTimeout(ctx, m.settings.Timeout)
	defer cancel()
	return m.direct(checkCtx, m.control).Code
}

type queuedNode struct {
	id       string
	outbound vless.Outbound
	budget   time.Duration
}

func (m *Monitor) prepare(ctx context.Context, nodes []subscription.Node, summary *Summary) ([]queuedNode, Error) {
	queue := make([]queuedNode, 0, len(nodes))
	for _, node := range nodes {
		if ctx.Err() != nil {
			break
		}
		if !node.Supported {
			continue
		}
		outbound, parseErr := vless.Parse(node.URI)
		if parseErr != nil {
			if err := m.record(ctx, summary, node.ID, storage.Check{
				CheckedAt: m.now(), Outcome: storage.Unsupported, ErrorCategory: storage.CategoryUnsupported,
			}); err != "" {
				return nil, err
			}
			continue
		}
		started := m.now()
		checkCtx, cancel := context.WithTimeout(ctx, m.settings.Timeout)
		code := m.engine.Validate(checkCtx, outbound)
		cancel()
		// Local validation spends part of the same node budget. Time waiting
		// for a free worker spends none of it.
		remaining := m.settings.Timeout - m.now().Sub(started)
		if code == probe.OK && remaining > 0 {
			queue = append(queue, queuedNode{id: node.ID, outbound: outbound, budget: remaining})
			continue
		}
		// A local test that uses up the budget has not attempted HTTPS.
		if code == probe.OK || code == probe.Timeout {
			code = probe.XrayValidation
		}
		if err := m.record(ctx, summary, node.ID, toCheck(m.now(), probe.Result{Code: code})); err != "" {
			return nil, err
		}
	}
	return queue, ""
}

type observation struct {
	id        string
	check     storage.Check
	attempted bool
}

// Only the cycle goroutine dispatches work and writes results. On the first
// store error it cancels active workers and drains their cleanup before exit.
func (m *Monitor) poll(ctx context.Context, queue []queuedNode, summary *Summary) Error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	limit := min(m.settings.Parallelism, len(queue))
	results := make(chan observation, limit)
	var running int
	var storeError Error
	var uncertain []observation
	for len(queue) > 0 || running > 0 {
		for len(queue) > 0 && running < limit && ctx.Err() == nil {
			node := queue[0]
			queue = queue[1:]
			active, err := m.store.NodeActive(ctx, m.settings.Subscription, node.id)
			if err != nil {
				if ctx.Err() == nil {
					storeError = ErrNodes
					stop()
				}
				break
			}
			if !active || ctx.Err() != nil {
				continue
			}
			running++
			go m.pollNode(ctx, node, results)
		}
		if running == 0 {
			break
		}
		result := <-results
		running--
		if result.attempted {
			summary.Checked++
		}
		if storeError != "" {
			summary.count(result.check)
			continue
		}
		if result.check.Outcome == storage.Failure && result.check.ErrorCategory != storage.CategoryHTTPStatus {
			uncertain = append(uncertain, result)
			continue
		}
		if storeError = m.record(ctx, summary, result.id, result.check); storeError != "" {
			stop()
		}
	}
	if storeError != "" {
		return storeError
	}
	if failures := summary.Failure + len(uncertain); failures >= 2 && failures >= summary.Success {
		summary.Rechecked = true
		summary.ControlRecheck = m.checkControl(ctx)
	}
	for _, result := range uncertain {
		if summary.ControlRecheck != probe.OK {
			result.check.Outcome = storage.Infrastructure
			result.check.ErrorCategory = storage.CategoryControl
		}
		if err := m.record(ctx, summary, result.id, result.check); err != "" {
			return err
		}
	}
	return ""
}

func (m *Monitor) pollNode(ctx context.Context, node queuedNode, results chan<- observation) {
	checkCtx, cancel := context.WithTimeout(ctx, node.budget)
	defer cancel()
	result := m.engine.VPN(checkCtx, node.outbound, m.vpn, true)
	results <- observation{id: node.id, check: toCheck(m.now(), result), attempted: result.Attempted}
}

func toCheck(now time.Time, result probe.Result) storage.Check {
	check := storage.Check{CheckedAt: now, ErrorCategory: storage.ErrorCategory(result.Code)}
	switch result.Code {
	case probe.OK:
		check.Outcome = storage.Success
		check.Latency = &result.Latency
	case probe.Timeout, probe.HTTPSRequest, probe.TLS, probe.HTTPStatus:
		check.Outcome = storage.Failure
	case probe.XrayConfig:
		check.Outcome = storage.Unsupported
	case probe.Cancelled:
		check.Outcome = storage.Cancelled
	default:
		check.Outcome = storage.Infrastructure
	}
	return check
}

func (m *Monitor) record(ctx context.Context, summary *Summary, id string, check storage.Check) Error {
	summary.count(check)
	// Even a cancelled check should be recorded. Bound the cleanup write
	// independently of the probe's deadline and the operator's signal.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	if err := m.store.RecordCheck(writeCtx, m.settings.Subscription, id, m.vpn.String(), check); err != nil {
		return ErrRecord
	}
	summary.Stored++
	return ""
}

func (s *Summary) count(check storage.Check) {
	switch check.Outcome {
	case storage.Success:
		s.Success++
	case storage.Failure:
		s.Failure++
	case storage.Unsupported:
		s.Unsupported++
	case storage.Cancelled:
		s.Cancelled++
	case storage.Infrastructure:
		s.Infrastructure++
	}
	if check.ErrorCategory != "" {
		s.add(string(check.ErrorCategory))
	}
}

func (s *Summary) add(category string) {
	if s.Categories == nil {
		s.Categories = make(map[string]int)
	}
	s.Categories[category]++
}
