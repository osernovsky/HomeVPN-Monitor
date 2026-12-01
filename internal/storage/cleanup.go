package storage

import (
	"context"
	"database/sql"

	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

type CleanupReport struct {
	Inspected       int  `json:"inspected"`
	ParserRejected  int  `json:"parser_rejected"`
	XrayRejected    int  `json:"xray_rejected"`
	Deactivate      int  `json:"deactivate"`
	PreserveHistory int  `json:"preserve_history"`
	DeleteNodes     int  `json:"delete_nodes"`
	DeleteSeries    int  `json:"delete_series"`
	DeleteResults   int  `json:"delete_measurements"`
	Applied         bool `json:"applied"`
}

// CleanupIncompatible rechecks stored links, including inactive ones. The
// maintenance command holds the watcher's lease when applying this operation.
func (s *Store) CleanupIncompatible(ctx context.Context, name string, checker *subscription.Importer, apply bool) (CleanupReport, error) {
	if !validSubscriptionName(name) || checker == nil {
		return CleanupReport{}, ErrInvalid
	}
	if s.version != schemaVersion {
		return CleanupReport{}, ErrMigration
	}
	previous, err := s.loadSubscription(ctx, name, false)
	if err != nil {
		return CleanupReport{}, err
	}
	if previous.revision == 0 {
		return CleanupReport{}, ErrNotFound
	}
	nodes := previous.snapshot.Nodes
	for index, node := range nodes {
		description, err := vless.Describe(node.URI)
		if err != nil || description.ID != node.ID {
			return CleanupReport{}, subscription.ErrInvalid
		}
		nodes[index].Supported = description.Supported
	}
	qualified, err := checker.Qualify(ctx, nodes)
	if err != nil {
		return CleanupReport{}, err
	}
	report := CleanupReport{Inspected: len(nodes), ParserRejected: len(qualified.RejectedParser),
		XrayRejected: len(qualified.RejectedXray)}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		var revision int64
		if err := tx.QueryRowContext(ctx, `SELECT revision FROM subscriptions WHERE name = ?`, name).Scan(&revision); err != nil {
			return err
		}
		if revision != previous.revision {
			return ErrStale
		}
		for _, group := range [][]string{qualified.RejectedParser, qualified.RejectedXray} {
			for _, id := range group {
				if err := cleanupNode(ctx, tx, name, id, apply, &report); err != nil {
					return err
				}
			}
		}
		if apply && (report.Deactivate != 0 || report.DeleteNodes != 0) {
			_, err := tx.ExecContext(ctx, `UPDATE subscriptions SET revision = revision + 1 WHERE name = ?`, name)
			return err
		}
		return nil
	})
	if err != nil {
		return CleanupReport{}, err
	}
	report.Applied = apply
	return report, nil
}

func cleanupNode(ctx context.Context, tx *sql.Tx, name, id string, apply bool, report *CleanupReport) error {
	var active, history bool
	var series, measurements int
	err := tx.QueryRowContext(ctx, `
		SELECT n.active, COUNT(DISTINCT s.id), COUNT(m.id),
		       MAX(CASE WHEN s.successes > 0 OR s.failures > 0 OR m.outcome IN ('success', 'failure') THEN 1 ELSE 0 END)
		FROM nodes AS n
		LEFT JOIN check_series AS s ON s.subscription_name = n.subscription_name AND s.config_id = n.config_id
		LEFT JOIN measurements AS m ON m.series_id = s.id
		WHERE n.subscription_name = ? AND n.config_id = ?
		GROUP BY n.active`, name, id).Scan(&active, &series, &measurements, &history)
	if err != nil {
		return err
	}
	if active {
		report.Deactivate++
		if apply {
			if _, err := tx.ExecContext(ctx, `UPDATE nodes SET active = 0 WHERE subscription_name = ? AND config_id = ?`, name, id); err != nil {
				return err
			}
		}
	}
	if history {
		report.PreserveHistory++
		return nil
	}
	report.DeleteNodes++
	report.DeleteSeries += series
	report.DeleteResults += measurements
	if !apply {
		return nil
	}
	for _, query := range []string{
		`DELETE FROM measurements WHERE series_id IN (SELECT id FROM check_series WHERE subscription_name = ? AND config_id = ?)`,
		`DELETE FROM check_series WHERE subscription_name = ? AND config_id = ?`,
		`DELETE FROM nodes WHERE subscription_name = ? AND config_id = ? AND active = 0`,
	} {
		if _, err := tx.ExecContext(ctx, query, name, id); err != nil {
			return err
		}
	}
	return nil
}
