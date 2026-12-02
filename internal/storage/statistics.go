package storage

import (
	"context"
	"database/sql"
	"time"
)

type Statistics struct {
	Total                int64 // All observations, including excluded outcomes.
	Successes            int64
	Failures             int64
	SuccessfulLatencySum time.Duration
	Last                 *Check
	AverageLatency       *time.Duration
	AverageLatency1HNS   *float64 // Fractional nanoseconds from SQLite AVG.
	Successful1H         int64
	Failure1H            *float64
	Failure24H           *float64
	Failure7D            *float64
	Valid1H              int64
	Valid24H             int64
	Valid7D              int64
}

// NodeStatistics brings together the display metadata and one target's statistics.
// It contains only fields needed to construct a local snapshot.
type NodeStatistics struct {
	ID, Name, Transport, Security string
	Statistics                    Statistics
}

const successfulHour = `m.checked_at_ns >= ?1 AND m.outcome = 'success' AND m.latency_ns >= 0`

const statisticsFields = `
	COALESCE(n.config_id, ''), COALESCE(n.display_name, ''), COALESCE(n.transport, ''), COALESCE(n.security, ''),
	COALESCE(s.total, 0), COALESCE(s.successes, 0), COALESCE(s.failures, 0),
	COALESCE(s.successful_latency_ns, 0), s.last_at_ns, s.last_outcome, s.last_latency_ns, s.last_error_category,
	COUNT(*) FILTER (WHERE m.checked_at_ns >= ?1),
	COUNT(*) FILTER (WHERE m.checked_at_ns >= ?1 AND m.outcome = 'failure'),
	COUNT(*) FILTER (WHERE m.checked_at_ns >= ?2),
	COUNT(*) FILTER (WHERE m.checked_at_ns >= ?2 AND m.outcome = 'failure'),
	COUNT(m.checked_at_ns), COUNT(*) FILTER (WHERE m.outcome = 'failure'),
	AVG(m.latency_ns) FILTER (WHERE ` + successfulHour + `),
	COUNT(*) FILTER (WHERE ` + successfulHour + `)`

const statisticsJoins = `
	LEFT JOIN check_series AS s ON s.subscription_name = n.subscription_name AND s.config_id = n.config_id AND s.https_target = ?5
	LEFT JOIN measurements AS m ON m.series_id = s.id AND m.checked_at_ns BETWEEN ?3 AND ?4 AND m.outcome IN ('success', 'failure')`

const singleStatistics = `SELECT ` + statisticsFields + `
	FROM nodes AS n` + statisticsJoins + `
	WHERE n.subscription_name = ?6 AND n.config_id = ?7
	GROUP BY n.subscription_name, n.config_id`

const activeStatistics = `SELECT ` + statisticsFields + subscriptionNodesJoin + ` AND n.active = 1 AND n.parser_supported = 1` + statisticsJoins + `
	WHERE sub.name = ?6
	GROUP BY n.subscription_name, n.config_id
	ORDER BY n.config_id`

// Statistics returns lifetime values and failure percentages for windows
// ending at now, inclusive. Nil values indicate an absence of observations.
func (s *Store) Statistics(ctx context.Context, name, nodeID, target string, now time.Time) (Statistics, error) {
	if nodeID == "" {
		return Statistics{}, ErrInvalid
	}
	args, err := statisticsArgs(name, target, now)
	if err != nil {
		return Statistics{}, err
	}
	row := s.db.QueryRowContext(ctx, singleStatistics, append(args, nodeID)...)
	node, err := scanStatistics(row)
	return node.Statistics, dbError(err)
}

// ActiveStatistics reads active membership and all statistics in one SELECT.
// The LEFT JOIN retains an empty subscription and returns no row for an unknown one.
func (r *Reader) ActiveStatistics(ctx context.Context, name, target string, now time.Time) ([]NodeStatistics, error) {
	args, err := statisticsArgs(name, target, now)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	rows, err := r.db.QueryContext(ctx, activeStatistics, args...)
	if err != nil {
		return nil, readerError(err)
	}
	defer rows.Close()
	nodes := make([]NodeStatistics, 0)
	found := false
	for rows.Next() {
		node, err := scanStatistics(rows)
		if err != nil {
			return nil, readerError(err)
		}
		found = true
		if node.ID != "" {
			nodes = append(nodes, node)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, readerError(err)
	}
	if !found {
		return nil, ErrNotFound
	}
	return nodes, nil
}

func statisticsArgs(name, target string, now time.Time) ([]any, error) {
	if !validSubscriptionName(name) {
		return nil, ErrInvalid
	}
	target, err := NormalizeTarget(target)
	if err != nil {
		return nil, err
	}
	end, err := timestamp(now)
	if err != nil {
		return nil, err
	}
	week, err := timestamp(now.Add(-retention))
	if err != nil {
		return nil, err
	}
	return []any{now.Add(-time.Hour).UnixNano(), now.Add(-24 * time.Hour).UnixNano(), week, end, target, name}, nil
}

func scanStatistics(row interface{ Scan(...any) error }) (NodeStatistics, error) {
	var node NodeStatistics
	stats := &node.Statistics
	var lastAt, lastLatency sql.NullInt64
	var lastOutcome, lastCategory sql.NullString
	var hourlyLatency sql.NullFloat64
	var hourFailures, dayFailures, weekFailures int64
	err := row.Scan(&node.ID, &node.Name, &node.Transport, &node.Security,
		&stats.Total, &stats.Successes, &stats.Failures, &stats.SuccessfulLatencySum,
		&lastAt, &lastOutcome, &lastLatency, &lastCategory,
		&stats.Valid1H, &hourFailures, &stats.Valid24H, &dayFailures, &stats.Valid7D, &weekFailures,
		&hourlyLatency, &stats.Successful1H)
	if err != nil {
		return NodeStatistics{}, err
	}
	if lastAt.Valid {
		stats.Last = &Check{
			CheckedAt:     time.Unix(0, lastAt.Int64).UTC(),
			Outcome:       Outcome(lastOutcome.String),
			ErrorCategory: ErrorCategory(lastCategory.String),
		}
		if lastLatency.Valid {
			latency := time.Duration(lastLatency.Int64)
			stats.Last.Latency = &latency
		}
		if !stats.Last.valid() {
			return NodeStatistics{}, ErrSchema
		}
	}
	if stats.Successes != 0 {
		average := stats.SuccessfulLatencySum / time.Duration(stats.Successes)
		stats.AverageLatency = &average
	}
	if hourlyLatency.Valid {
		stats.AverageLatency1HNS = &hourlyLatency.Float64
	}
	stats.Failure1H = failurePercentage(stats.Valid1H, hourFailures)
	stats.Failure24H = failurePercentage(stats.Valid24H, dayFailures)
	stats.Failure7D = failurePercentage(stats.Valid7D, weekFailures)
	return node, nil
}

func failurePercentage(total, failures int64) *float64 {
	if total == 0 {
		return nil
	}
	percent := 100 * float64(failures) / float64(total)
	return &percent
}
