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
	Failure1H            *float64
	Failure24H           *float64
	Failure7D            *float64
}

// Statistics returns lifetime values and failure percentages for windows
// ending at now, inclusive. Nil values indicate an absence of observations.
func (s *Store) Statistics(ctx context.Context, name, nodeID, target string, now time.Time) (Statistics, error) {
	if !validSubscriptionName(name) || nodeID == "" {
		return Statistics{}, ErrInvalid
	}
	target, err := normalizeTarget(target)
	if err != nil {
		return Statistics{}, err
	}
	end, err := timestamp(now)
	if err != nil {
		return Statistics{}, err
	}
	week, err := timestamp(now.Add(-retention))
	if err != nil {
		return Statistics{}, err
	}
	var stats Statistics
	var lastAt, lastLatency sql.NullInt64
	var lastOutcome, lastCategory sql.NullString
	var hourTotal, hourFailures, dayTotal, dayFailures, weekTotal, weekFailures int64
	// One statement gives a consistent view of both tables, including when a
	// writer is recording an observation or pruning old measurements.
	err = s.db.QueryRowContext(ctx, `
		SELECT COALESCE(s.total, 0), COALESCE(s.successes, 0), COALESCE(s.failures, 0),
		       COALESCE(s.successful_latency_ns, 0), s.last_at_ns, s.last_outcome, s.last_latency_ns, s.last_error_category,
		       COUNT(*) FILTER (WHERE m.checked_at_ns >= ?1),
		       COUNT(*) FILTER (WHERE m.checked_at_ns >= ?1 AND m.outcome = 'failure'),
		       COUNT(*) FILTER (WHERE m.checked_at_ns >= ?2),
		       COUNT(*) FILTER (WHERE m.checked_at_ns >= ?2 AND m.outcome = 'failure'),
		       COUNT(m.checked_at_ns), COUNT(*) FILTER (WHERE m.outcome = 'failure')
		FROM nodes AS n
		LEFT JOIN check_series AS s ON s.subscription_name = n.subscription_name AND s.config_id = n.config_id AND s.https_target = ?5
		LEFT JOIN measurements AS m ON m.series_id = s.id AND m.checked_at_ns BETWEEN ?3 AND ?4 AND m.outcome IN ('success', 'failure')
		WHERE n.subscription_name = ?6 AND n.config_id = ?7
		GROUP BY n.subscription_name, n.config_id`,
		now.Add(-time.Hour).UnixNano(), now.Add(-24*time.Hour).UnixNano(), week, end, target, name, nodeID).Scan(
		&stats.Total, &stats.Successes, &stats.Failures, &stats.SuccessfulLatencySum,
		&lastAt, &lastOutcome, &lastLatency, &lastCategory,
		&hourTotal, &hourFailures, &dayTotal, &dayFailures, &weekTotal, &weekFailures)
	if err != nil {
		return Statistics{}, dbError(err)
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
	}
	if stats.Successes != 0 {
		average := stats.SuccessfulLatencySum / time.Duration(stats.Successes)
		stats.AverageLatency = &average
	}
	stats.Failure1H = failurePercentage(hourTotal, hourFailures)
	stats.Failure24H = failurePercentage(dayTotal, dayFailures)
	stats.Failure7D = failurePercentage(weekTotal, weekFailures)
	return stats, nil
}

func failurePercentage(total, failures int64) *float64 {
	if total == 0 {
		return nil
	}
	percent := 100 * float64(failures) / float64(total)
	return &percent
}
