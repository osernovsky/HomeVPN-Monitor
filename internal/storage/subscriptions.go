package storage

import (
	"context"
	"database/sql"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

type storedSubscription struct {
	source   string
	revision int64
	snapshot subscription.Snapshot
}

// RefreshSubscription imports on demand. An empty source uses the saved URL.
// A failed or stale import leaves both the previous URL and membership intact.
func (s *Store) RefreshSubscription(ctx context.Context, name, source string, importer *subscription.Importer) (subscription.Report, error) {
	if !validSubscriptionName(name) || importer == nil {
		return subscription.Report{}, ErrInvalid
	}
	if s.version != schemaVersion {
		return subscription.Report{}, ErrMigration
	}
	previous, err := s.loadSubscription(ctx, name, false)
	if err != nil {
		return subscription.Report{}, err
	}
	if source == "" {
		source = previous.source
	}
	if source == "" {
		s.noteImportFailure(ctx, name, subscription.Report{}, ErrSource)
		return subscription.Report{}, ErrSource
	}
	// HTTPS and local Xray tests run outside the write transaction. The
	// revision rejects a response that lost a concurrent refresh.
	result, err := importer.Refresh(ctx, source, previous.snapshot)
	if err != nil {
		s.noteImportFailure(ctx, name, result.Report, err)
		return result.Report, err
	}
	uncommitted := result.Report
	result.Report.Accepted = result.Report.Compatible
	result.Report.Uncommitted = 0
	result.Report.Committed = true
	err = s.saveSubscription(ctx, name, source, previous.revision, result)
	if err != nil {
		uncommitted.Changes = subscription.ChangeCounts{}
		s.noteImportFailure(ctx, name, uncommitted, err)
		return uncommitted, err
	}
	return result.Report, nil
}

// ActiveNodes returns the monitorable membership. Legacy parser exclusions
// remain in storage until an explicit maintenance operation.
func (s *Store) ActiveNodes(ctx context.Context, name string) ([]subscription.Node, error) {
	if !validSubscriptionName(name) {
		return nil, ErrInvalid
	}
	loaded, err := s.loadSubscription(ctx, name, true)
	if err != nil {
		return nil, err
	}
	if loaded.revision == 0 {
		return nil, ErrNotFound
	}
	return loaded.snapshot.Nodes, nil
}

// NodeActive checks current membership just before dispatching a queued probe.
func (s *Store) NodeActive(ctx context.Context, name, nodeID string) (bool, error) {
	if !validSubscriptionName(name) || nodeID == "" {
		return false, ErrInvalid
	}
	var active bool
	err := s.db.QueryRowContext(ctx, `SELECT active AND parser_supported FROM nodes WHERE subscription_name = ? AND config_id = ?`, name, nodeID).Scan(&active)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return active, dbError(err)
}

func validSubscriptionName(name string) bool {
	return strings.TrimSpace(name) != "" && len(name) <= 256 && utf8.ValidString(name) && strings.IndexFunc(name, unicode.IsControl) < 0
}

const subscriptionNodesJoin = `
	FROM subscriptions AS sub
	LEFT JOIN nodes AS n ON n.subscription_name = sub.name`

// Read the URL, revision and membership in one SELECT so they belong to the
// same committed snapshot. An empty config ID is the LEFT JOIN's missing row.
func (s *Store) loadSubscription(ctx context.Context, name string, activeOnly bool) (storedSubscription, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT sub.source_url, sub.revision, COALESCE(n.config_id, ''),
		       COALESCE(n.display_name, ''), COALESCE(n.uri, ''), COALESCE(n.transport, ''),
		       COALESCE(n.security, ''), COALESCE(n.parser_supported, 0), COALESCE(n.active, 0)`+subscriptionNodesJoin+` AND (NOT ? OR (n.active = 1 AND n.parser_supported = 1))
		WHERE sub.name = ? ORDER BY n.config_id`, activeOnly, name)
	if err != nil {
		return storedSubscription{}, dbError(err)
	}
	defer rows.Close()
	var loaded storedSubscription
	for rows.Next() {
		var node subscription.Node
		if err := rows.Scan(&loaded.source, &loaded.revision, &node.ID, &node.Name, &node.URI,
			&node.Transport, &node.Security, &node.Supported, &node.Active); err != nil {
			return storedSubscription{}, dbError(err)
		}
		if node.ID != "" {
			loaded.snapshot.Nodes = append(loaded.snapshot.Nodes, node)
		}
	}
	if err := rows.Err(); err != nil {
		return storedSubscription{}, dbError(err)
	}
	return loaded, nil
}

func (s *Store) saveSubscription(ctx context.Context, name, source string, revision int64, result subscription.Result) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		change, err := tx.ExecContext(ctx, `
			INSERT INTO subscriptions (name, source_url, revision) VALUES (?1, ?2, ?3 + 1)
			ON CONFLICT (name) DO UPDATE SET source_url = excluded.source_url, revision = excluded.revision
			WHERE subscriptions.revision = ?3`, name, source, revision)
		if err != nil {
			return err
		}
		updated, err := change.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return ErrStale
		}
		for _, inactive := range [][]string{result.Plan.Disappeared, result.Plan.Excluded} {
			for _, id := range inactive {
				if _, err := tx.ExecContext(ctx, `UPDATE nodes SET active = 0 WHERE subscription_name = ? AND config_id = ?`, name, id); err != nil {
					return err
				}
			}
		}
		for _, node := range result.Snapshot.Nodes {
			if !node.Active {
				continue
			}
			// Update in place. Replacing or deleting the row would break the
			// relationship between the stable identity and its check history.
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO nodes (subscription_name, config_id, display_name, uri, transport, security, parser_supported, active)
				VALUES (?, ?, ?, ?, ?, ?, ?, 1)
				ON CONFLICT (subscription_name, config_id) DO UPDATE SET
				    display_name = excluded.display_name, uri = excluded.uri, transport = excluded.transport,
				    security = excluded.security, parser_supported = excluded.parser_supported, active = 1`,
				name, node.ID, node.Name, node.URI, node.Transport, node.Security, node.Supported); err != nil {
				return err
			}
		}
		return recordImport(ctx, tx, name, result.Report, "")
	})
}
