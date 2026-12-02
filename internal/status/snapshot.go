// Package status builds the private numeric snapshot used by the local CLI.
package status

import (
	"context"
	"errors"
	"math"
	"net/url"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
)

var ErrSettings = errors.New("invalid_snapshot_settings")

const Unknown storage.Outcome = "unknown"

type Settings struct {
	Subscription string
	Target       string
	Interval     time.Duration
	StaleAfter   time.Duration // Zero uses twice the interval.
}

// Snapshot is a private response. Node names can contain arbitrary labels
// supplied by a subscription provider.
type Snapshot struct {
	GeneratedAt  time.Time `json:"generated_at"`
	Target       string    `json:"target"` // Normalized HTTPS origin with a trailing slash.
	IntervalMS   float64   `json:"interval_ms"`
	StaleAfterMS float64   `json:"stale_after_ms"`
	Summary      Summary   `json:"summary"`
	Nodes        []Node    `json:"nodes"`
}

type Summary struct {
	Active         int   `json:"active"`
	Success        int   `json:"success"`
	Failure        int   `json:"failure"`
	Unsupported    int   `json:"unsupported"`
	Unknown        int   `json:"unknown"`
	Infrastructure int   `json:"infrastructure"`
	Cancelled      int   `json:"cancelled"`
	Skipped        int   `json:"skipped"`
	Stale          int   `json:"stale"`
	ValidLifetime  int64 `json:"valid_lifetime"`
}

type Node struct {
	ID                 string                 `json:"id"`
	Name               string                 `json:"name"`
	Transport          string                 `json:"transport"`
	Security           string                 `json:"security"`
	State              storage.Outcome        `json:"state"`
	LastCheckedAt      *time.Time             `json:"last_checked_at"`
	LastLatencyMS      *float64               `json:"last_latency_ms"`
	AverageLatencyMS   *float64               `json:"average_latency_ms"`
	AverageLatency1HMS *float64               `json:"average_latency_1h_ms"`
	Successful1H       int64                  `json:"successful_1h"`
	Windows            Windows                `json:"windows"`
	LifetimeSuccesses  int64                  `json:"lifetime_successes"`
	LifetimeFailures   int64                  `json:"lifetime_failures"`
	LastErrorCategory  *storage.ErrorCategory `json:"last_error_category"`
	Stale              bool                   `json:"stale"`
}

type Windows struct {
	Hour Window `json:"1h"`
	Day  Window `json:"24h"`
	Week Window `json:"7d"`
}

type Window struct {
	Valid          int64    `json:"valid"`
	FailurePercent *float64 `json:"failure_percent"`
}

// Capture uses the same instant for the time windows and staleness. SQLite
// reads active membership, the latest checks and aggregates in one query.
func Capture(ctx context.Context, reader *storage.Reader, settings Settings, now time.Time) (Snapshot, error) {
	if settings.Interval <= 0 || settings.StaleAfter < 0 {
		return Snapshot{}, ErrSettings
	}
	staleAfter := settings.StaleAfter
	if staleAfter == 0 {
		if settings.Interval > math.MaxInt64/2 {
			return Snapshot{}, ErrSettings
		}
		staleAfter = 2 * settings.Interval
	}
	normalized, err := storage.NormalizeTarget(settings.Target)
	if err != nil {
		return Snapshot{}, ErrSettings
	}
	endpoint, err := url.Parse(normalized)
	if err != nil {
		return Snapshot{}, ErrSettings
	}
	now = now.UTC()
	rows, err := reader.ActiveStatistics(ctx, settings.Subscription, normalized, now)
	if err != nil {
		return Snapshot{}, err
	}
	// Paths and query strings may carry secrets. Keep the origin as the display
	// label while using the complete normalized URL as the statistics key.
	origin := url.URL{Scheme: endpoint.Scheme, Host: endpoint.Host, Path: "/"}
	result := Snapshot{
		GeneratedAt: now, Target: origin.String(), IntervalMS: milliseconds(settings.Interval),
		StaleAfterMS: milliseconds(staleAfter), Summary: Summary{Active: len(rows)},
		Nodes: make([]Node, 0, len(rows)),
	}
	for _, row := range rows {
		node := snapshotNode(row, now, staleAfter)
		result.Nodes = append(result.Nodes, node)
		result.Summary.count(node)
	}
	return result, nil
}

func snapshotNode(row storage.NodeStatistics, now time.Time, staleAfter time.Duration) Node {
	stats := row.Statistics
	node := Node{
		ID: row.ID, Name: row.Name, Transport: row.Transport, Security: row.Security, State: Unknown,
		AverageLatencyMS: optionalMilliseconds(stats.AverageLatency), Successful1H: stats.Successful1H,
		Windows: Windows{
			Hour: Window{Valid: stats.Valid1H, FailurePercent: stats.Failure1H},
			Day:  Window{Valid: stats.Valid24H, FailurePercent: stats.Failure24H},
			Week: Window{Valid: stats.Valid7D, FailurePercent: stats.Failure7D},
		},
		LifetimeSuccesses: stats.Successes, LifetimeFailures: stats.Failures,
	}
	if stats.AverageLatency1HNS != nil {
		average := *stats.AverageLatency1HNS / float64(time.Millisecond)
		node.AverageLatency1HMS = &average
	}
	if last := stats.Last; last != nil {
		node.State = last.Outcome
		node.LastCheckedAt = &last.CheckedAt
		node.LastLatencyMS = optionalMilliseconds(last.Latency)
		if last.ErrorCategory != "" {
			node.LastErrorCategory = &last.ErrorCategory
		}
		node.Stale = now.Sub(last.CheckedAt) > staleAfter
	}
	return node
}

func (s *Summary) count(node Node) {
	s.ValidLifetime += node.LifetimeSuccesses + node.LifetimeFailures
	if node.Stale {
		s.Stale++
	}
	switch node.State {
	case storage.Success:
		s.Success++
	case storage.Failure:
		s.Failure++
	case storage.Unsupported:
		s.Unsupported++
	case Unknown:
		s.Unknown++
	case storage.Infrastructure:
		s.Infrastructure++
	case storage.Cancelled:
		s.Cancelled++
	case storage.Skipped:
		s.Skipped++
	}
}

func milliseconds(value time.Duration) float64 { return float64(value) / float64(time.Millisecond) }

func optionalMilliseconds(value *time.Duration) *float64 {
	if value == nil {
		return nil
	}
	number := milliseconds(*value)
	return &number
}
