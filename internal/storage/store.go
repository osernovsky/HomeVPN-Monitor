// Package storage keeps subscription state and check history in a private SQLite database.
package storage

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"net/url"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// Error is a fixed diagnostic category. SQLite errors and filesystem paths
// stay internal because they can contain private data.
type Error string

func (e Error) Error() string { return string(e) }

const (
	ErrInvalid     Error = "invalid_storage_input"
	ErrNotFound    Error = "storage_not_found"
	ErrSource      Error = "subscription_url_required"
	ErrStale       Error = "concurrent_subscription_refresh"
	ErrPermissions Error = "unsafe_storage_permissions"
	ErrDatabase    Error = "storage_database"
	ErrSchema      Error = "unsupported_storage_schema"
	ErrMigration   Error = "storage_migration_required"
)

const (
	databaseName  = "homevpn.sqlite3"
	applicationID = 0x4856504d // HVPM
	legacyVersion = 1
	schemaVersion = 2
)

//go:embed schema.sql
var schemaV1 string

//go:embed migration_002.sql
var migrationV2 string

type Store struct {
	db      *sql.DB
	version int
}

// Open creates or opens the database in a dedicated, private state directory.
// Use a trusted parent directory and keep runtime state outside the checkout.
func Open(ctx context.Context, dir string) (*Store, error) {
	return open(ctx, dir, true, false)
}

// OpenExisting does not initialize an empty file or create a missing database.
func OpenExisting(ctx context.Context, dir string) (*Store, error) {
	return open(ctx, dir, false, false)
}

// Migrate explicitly upgrades an existing database. Ordinary readers and
// writers never upgrade a database they find on disk.
func Migrate(ctx context.Context, dir string) error {
	store, err := open(ctx, dir, false, true)
	if err != nil {
		return err
	}
	return store.Close()
}

func open(ctx context.Context, dir string, create, upgrade bool) (*Store, error) {
	path, err := prepareDatabase(dir, create)
	if err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: path}
	dsn.RawQuery = url.Values{
		"mode":    {"rw"},
		"_txlock": {"immediate"},
		"_pragma": {"busy_timeout(5000)", "foreign_keys(ON)", "synchronous(FULL)", "temp_store(MEMORY)"},
	}.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, dbError(err)
	}
	// Serialize the small local workload on one connection per Store. SQLite's
	// write lock and busy timeout also protect concurrent Store instances.
	db.SetMaxOpenConns(1)
	store := &Store{db: db}
	if err := store.prepareSchema(ctx, create, upgrade); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error { return dbError(s.db.Close()) }

func prepareDatabase(dir string, create bool) (string, error) {
	if dir == "" {
		return "", ErrInvalid
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", ErrInvalid
	}
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", ErrPermissions
		}
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode() != os.ModeDir|0o700 {
		return "", ErrPermissions
	}

	// Create the file ourselves so it starts at 0600 regardless of SQLite's
	// defaults. SQLite then uses the database mode for its rollback journal.
	path := filepath.Join(dir, databaseName)
	if create {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			if file.Close() != nil {
				return "", ErrDatabase
			}
		} else if !errors.Is(err, os.ErrExist) {
			return "", ErrPermissions
		}
	}
	for _, suffix := range []string{"", "-journal", "-wal", "-shm"} {
		info, err := os.Lstat(path + suffix)
		if suffix != "" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info.Mode() != 0o600 {
			return "", ErrPermissions
		}
	}
	return path, nil
}

func (s *Store) prepareSchema(ctx context.Context, create, upgrade bool) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		// Use SQLite's default rollback journal. Leave the journal mode of an
		// existing file alone, including when the file belongs to another app.
		var journalMode string
		if err := tx.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
			return err
		}
		if journalMode != "delete" {
			return ErrSchema
		}
		var application, version int
		if err := tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&application); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
			return err
		}
		switch {
		case application == applicationID && version == schemaVersion:
			s.version = schemaVersion
			return nil
		case application == applicationID && version == legacyVersion:
			if !upgrade {
				s.version = legacyVersion
				return nil
			}
		case application == 0 && version == 0 && create:
			var objects int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_schema").Scan(&objects); err != nil {
				return err
			}
			if objects != 0 {
				return ErrSchema
			}
			if _, err := tx.ExecContext(ctx, schemaV1); err != nil {
				return err
			}
		default:
			return ErrSchema
		}
		if _, err := tx.ExecContext(ctx, migrationV2); err != nil {
			return err
		}
		s.version = schemaVersion
		return nil
	})
}

func (s *Store) transaction(ctx context.Context, write func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return dbError(err)
	}
	defer tx.Rollback()
	if err := write(tx); err != nil {
		return dbError(err)
	}
	return dbError(tx.Commit())
}

func dbError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	default:
		if category, ok := err.(Error); ok {
			return category
		}
		return ErrDatabase
	}
}
