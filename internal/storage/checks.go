package storage

import (
	"context"
	"database/sql"
	"time"
)

const retention = 7 * 24 * time.Hour

type Outcome string

const (
	Success        Outcome = "success"
	Failure        Outcome = "failure"
	Unsupported    Outcome = "unsupported"
	Skipped        Outcome = "skipped"
	Cancelled      Outcome = "cancelled"
	Infrastructure Outcome = "infrastructure"
)

// ErrorCategory carries a fixed code. Callers must classify the observation
// and must not pass request errors, URLs or Xray stderr to the store.
type ErrorCategory string

const (
	CategoryTimeout           ErrorCategory = "timeout"
	CategoryHTTPSRequest      ErrorCategory = "https_request"
	CategoryHTTPStatus        ErrorCategory = "http_status"
	CategoryTLS               ErrorCategory = "tls"
	CategoryNetwork           ErrorCategory = "network"
	CategoryUnsupported       ErrorCategory = "unsupported_vless"
	CategoryXrayConfig        ErrorCategory = "xray_config"
	CategorySkipped           ErrorCategory = "skipped"
	CategoryCancelled         ErrorCategory = "cancelled"
	CategoryControl           ErrorCategory = "control_failed"
	CategorySetup             ErrorCategory = "setup"
	CategoryXrayStart         ErrorCategory = "xray_start"
	CategoryXrayMissing       ErrorCategory = "xray_missing"
	CategoryXrayValidate      ErrorCategory = "xray_validation"
	CategoryCleanup           ErrorCategory = "cleanup"
	CategoryAddressBlocked    ErrorCategory = "address_blocked"
	CategoryAddressUnresolved ErrorCategory = "address_unresolved"
)

type Check struct {
	CheckedAt     time.Time
	Outcome       Outcome
	Latency       *time.Duration // From request start to HTTPS headers, for a success.
	ErrorCategory ErrorCategory
}

func (c Check) valid() bool {
	if c.Outcome == Success {
		return c.Latency != nil && *c.Latency >= 0 && c.ErrorCategory == ""
	}
	if c.Latency != nil {
		return false
	}
	switch c.Outcome {
	case Failure:
		switch c.ErrorCategory {
		case CategoryTimeout, CategoryHTTPSRequest, CategoryHTTPStatus, CategoryTLS, CategoryNetwork:
			return true
		}
	case Unsupported:
		return c.ErrorCategory == CategoryUnsupported || c.ErrorCategory == CategoryXrayConfig
	case Skipped:
		return c.ErrorCategory == CategorySkipped || c.ErrorCategory == CategoryControl
	case Cancelled:
		return c.ErrorCategory == CategoryCancelled
	case Infrastructure:
		switch c.ErrorCategory {
		case CategoryControl, CategorySetup, CategoryXrayStart, CategoryXrayConfig,
			CategoryXrayMissing, CategoryXrayValidate, CategoryCleanup, CategoryTimeout, CategoryAddressBlocked, CategoryAddressUnresolved:
			return true
		}
	}
	return false
}

// RecordCheck saves one completed observation and its lifetime counters in
// one transaction. An observation in flight may finish after a node vanishes.
func (s *Store) RecordCheck(ctx context.Context, name, nodeID, target string, check Check) error {
	if !validSubscriptionName(name) || nodeID == "" || !check.valid() {
		return ErrInvalid
	}
	target, err := NormalizeTarget(target)
	if err != nil {
		return err
	}
	checkedAt, err := timestamp(check.CheckedAt)
	if err != nil {
		return err
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var seriesID int64
		// A late observation still contributes to the lifetime counters. Only
		// the latest timestamp (last recorded on a tie) updates the last check.
		err := tx.QueryRowContext(ctx, `
			INSERT INTO check_series (subscription_name, config_id, https_target, total,
			    successes, failures, successful_latency_ns, last_at_ns, last_outcome, last_latency_ns, last_error_category)
			SELECT ?1, ?2, ?3, 1, ?5 = 'success', ?5 = 'failure', COALESCE(?6, 0), ?4, ?5, ?6, ?7
			FROM nodes WHERE subscription_name = ?1 AND config_id = ?2
			ON CONFLICT (subscription_name, config_id, https_target) DO UPDATE SET
			    total = check_series.total + 1,
			    successes = check_series.successes + excluded.successes,
			    failures = check_series.failures + excluded.failures,
			    successful_latency_ns = check_series.successful_latency_ns + excluded.successful_latency_ns,
			    last_at_ns = MAX(check_series.last_at_ns, excluded.last_at_ns),
			    last_outcome = CASE WHEN excluded.last_at_ns >= check_series.last_at_ns THEN excluded.last_outcome ELSE check_series.last_outcome END,
			    last_latency_ns = CASE WHEN excluded.last_at_ns >= check_series.last_at_ns THEN excluded.last_latency_ns ELSE check_series.last_latency_ns END,
			    last_error_category = CASE WHEN excluded.last_at_ns >= check_series.last_at_ns THEN excluded.last_error_category ELSE check_series.last_error_category END
			RETURNING id`, name, nodeID, target, checkedAt, check.Outcome, check.Latency, check.ErrorCategory).Scan(&seriesID)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO measurements (series_id, checked_at_ns, outcome, latency_ns, error_category)
			VALUES (?, ?, ?, ?, ?)`, seriesID, checkedAt, check.Outcome, check.Latency, check.ErrorCategory)
		return err
	})
}

// PruneChecks deletes observations strictly older than seven days. Lifetime
// statistics and the last check are stored separately and remain available.
func (s *Store) PruneChecks(ctx context.Context, now time.Time) (int64, error) {
	if _, err := timestamp(now); err != nil {
		return 0, err
	}
	cutoff, err := timestamp(now.Add(-retention))
	if err != nil {
		return 0, err
	}
	result, err := s.db.ExecContext(ctx, `DELETE FROM measurements WHERE checked_at_ns < ?`, cutoff)
	if err != nil {
		return 0, dbError(err)
	}
	count, err := result.RowsAffected()
	return count, dbError(err)
}

func timestamp(t time.Time) (int64, error) {
	nanos := t.UnixNano()
	if !time.Unix(0, nanos).Equal(t) {
		return 0, ErrInvalid
	}
	return nanos, nil
}
