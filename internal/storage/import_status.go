package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

type ImportCounts struct {
	ReportVersion  int  `json:"report_version,omitempty"`
	Total          int  `json:"total"`
	New            int  `json:"new"`
	Existing       int  `json:"existing"`
	Disappeared    int  `json:"disappeared"`
	Returned       int  `json:"returned"`
	Unsupported    int  `json:"unsupported"`
	Accepted       int  `json:"accepted"`
	Incompatible   int  `json:"incompatible"`
	ParserRejected int  `json:"parser_rejected"`
	XrayRejected   int  `json:"xray_rejected"`
	Foreign        int  `json:"foreign"`
	Duplicates     int  `json:"duplicates"`
	Invalid        int  `json:"invalid"`
	Uncommitted    int  `json:"uncommitted"`
	Excluded       int  `json:"excluded"`
	Committed      bool `json:"committed"`
}

type ImportOperation struct {
	FinishedAt time.Time    `json:"finished_at"`
	Category   string       `json:"error_category,omitempty"`
	Counts     ImportCounts `json:"counts"`
}

type SubscriptionInfo struct {
	HasSource      bool             `json:"has_source"`
	LastSuccessful *time.Time       `json:"last_successful"`
	LastOperation  *ImportOperation `json:"last_operation"`
	NeedsMigration bool             `json:"needs_migration"`
}

func SummarizeImport(report subscription.Report) ImportCounts {
	return ImportCounts{
		ReportVersion: 2,
		Total:         report.Rows, New: report.Changes.New, Existing: report.Changes.Existing,
		Disappeared: report.Changes.Disappeared, Returned: report.Changes.Returned,
		Unsupported: report.Unsupported + report.Foreign,
		Accepted:    report.Accepted, Incompatible: report.Unsupported,
		ParserRejected: report.ParserRejected, XrayRejected: report.XrayRejected,
		Foreign: report.Foreign, Duplicates: report.Duplicates, Invalid: report.Invalid,
		Uncommitted: report.Uncommitted, Excluded: report.Changes.Excluded, Committed: report.Committed,
	}
}

// ImportCategory projects only known, public diagnostic codes.
func ImportCategory(err error) string {
	var importErr subscription.Error
	var storeErr Error
	switch {
	case errors.As(err, &importErr):
		return string(importErr)
	case errors.As(err, &storeErr):
		return string(storeErr)
	case errors.Is(err, context.Canceled):
		return string(subscription.ErrCancelled)
	case errors.Is(err, context.DeadlineExceeded):
		return string(subscription.ErrTimeout)
	default:
		return "import"
	}
}

func storedImportCategory(value string) string {
	switch subscription.Error(value) {
	case subscription.ErrURL, subscription.ErrTimeout, subscription.ErrCancelled, subscription.ErrTLS,
		subscription.ErrNetwork, subscription.ErrRedirect, subscription.ErrHTTP, subscription.ErrTooLarge,
		subscription.ErrFormat, subscription.ErrEmpty, subscription.ErrInvalid, subscription.ErrNoUsable,
		subscription.ErrAddressBlocked, subscription.ErrAddressUnresolved,
		subscription.ErrXrayRequired, subscription.ErrXrayMissing, subscription.ErrXrayHealth, subscription.ErrXrayStart,
		subscription.ErrXrayTemporary, subscription.ErrXrayAmbiguous, subscription.ErrXrayTimeout, subscription.ErrXrayChanged:
		return value
	}
	switch Error(value) {
	case "", ErrInvalid, ErrNotFound, ErrSource, ErrStale, ErrPermissions, ErrDatabase, ErrSchema, ErrMigration, ErrBusy:
		return value
	default:
		return "import"
	}
}

func recordImport(ctx context.Context, tx *sql.Tx, name string, report subscription.Report, category string) error {
	counts, err := json.Marshal(SummarizeImport(report))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO subscription_imports (subscription_name, finished_ns, successful_ns, category, counts)
		VALUES (?1, ?2, CASE WHEN ?3 = '' THEN ?2 END, ?3, ?4)
		ON CONFLICT (subscription_name) DO UPDATE SET finished_ns = excluded.finished_ns,
		    successful_ns = COALESCE(excluded.successful_ns, subscription_imports.successful_ns),
		    category = excluded.category, counts = excluded.counts`,
		name, time.Now().UnixNano(), category, string(counts))
	return err
}

func (s *Store) noteImportFailure(ctx context.Context, name string, report subscription.Report, err error) {
	// Recording diagnostics cannot replace the original error. If the caller
	// cancelled, or SQLite itself failed, the previous diagnostic may remain.
	if ctx.Err() == nil {
		_ = s.transaction(ctx, func(tx *sql.Tx) error {
			return recordImport(ctx, tx, name, report, ImportCategory(err))
		})
	}
}

// SubscriptionInfo never selects the saved source URL itself.
func (r *Reader) SubscriptionInfo(ctx context.Context, name string) (SubscriptionInfo, error) {
	if !validSubscriptionName(name) {
		return SubscriptionInfo{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	var info SubscriptionInfo
	const hasSource = `EXISTS(SELECT 1 FROM subscriptions WHERE name = ?1 AND source_url <> '')`
	if r.version == legacyVersion {
		info.NeedsMigration = true
		err := r.db.QueryRowContext(ctx, "SELECT "+hasSource, name).Scan(&info.HasSource)
		return info, readerError(err)
	}
	var finished, successful sql.NullInt64
	var category, counts sql.NullString
	err := r.db.QueryRowContext(ctx, `SELECT `+hasSource+`, i.finished_ns, i.successful_ns, i.category, i.counts
		FROM (SELECT ?1 AS name) requested
		LEFT JOIN subscription_imports i ON i.subscription_name = requested.name`, name).
		Scan(&info.HasSource, &finished, &successful, &category, &counts)
	if err != nil {
		return SubscriptionInfo{}, readerError(err)
	}
	if successful.Valid {
		value := time.Unix(0, successful.Int64).UTC()
		info.LastSuccessful = &value
	}
	if finished.Valid {
		op := ImportOperation{FinishedAt: time.Unix(0, finished.Int64).UTC(), Category: storedImportCategory(category.String)}
		if err := json.Unmarshal([]byte(counts.String), &op.Counts); err != nil {
			return SubscriptionInfo{}, ErrDatabase
		}
		info.LastOperation = &op
	}
	return info, nil
}

// ActiveURI retrieves one original URI without loading a subscription or a
// list of its other secrets. Known legacy parser exclusions are inaccessible.
func (r *Reader) ActiveURI(ctx context.Context, name, id string) (string, error) {
	if !validSubscriptionName(name) || id == "" || len(id) > 128 {
		return "", ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	var uri string
	err := r.db.QueryRowContext(ctx, `SELECT uri FROM nodes
		WHERE subscription_name = ? AND config_id = ? AND active = 1 AND parser_supported = 1
		AND lower(substr(uri, 1, 8)) = 'vless://'`, name, id).Scan(&uri)
	return uri, readerError(err)
}
