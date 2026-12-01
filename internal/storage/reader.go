package storage

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const (
	ErrDatabaseMissing Error = "storage_missing"
	ErrBusy            Error = "storage_busy"
	readTimeout              = 2 * time.Second
)

// Reader opens the existing Store schema without access to the write API.
type Reader struct {
	db      *sql.DB
	version int
}

// OpenReader checks the existing private state and opens SQLite without
// creating directories, initializing a database, or running migrations.
func OpenReader(ctx context.Context, dir string) (*Reader, error) {
	if dir == "" {
		return nil, ErrInvalid
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, ErrInvalid
	}
	if err := readFileMode(dir, os.ModeDir|0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, databaseName)
	if err := readFileMode(path, 0o600); err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: path}
	dsn.RawQuery = url.Values{
		"mode":    {"ro"},
		"_pragma": {"busy_timeout(250)", "query_only(ON)", "temp_store(MEMORY)"},
	}.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, readerError(err)
	}
	db.SetMaxOpenConns(1)
	reader := &Reader{db: db}
	if err := reader.checkSchema(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return reader, nil
}

func (r *Reader) Close() error { return readerError(r.db.Close()) }

func (r *Reader) checkSchema(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	var application, version int
	var journalMode string
	err := r.db.QueryRowContext(ctx, `
		SELECT application_id, user_version, journal_mode
		FROM pragma_application_id(), pragma_user_version(), pragma_journal_mode()`,
	).Scan(&application, &version, &journalMode)
	if err != nil {
		return readerError(err)
	}
	if application != applicationID || (version != schemaVersion && version != legacyVersion) || journalMode != "delete" {
		return ErrSchema
	}
	r.version = version
	return nil
}

func readFileMode(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return ErrDatabaseMissing
	}
	if err != nil || info.Mode() != mode {
		return ErrPermissions
	}
	return nil
}

func readerError(err error) error {
	var sqliteErr *sqlite.Error
	if errors.As(err, &sqliteErr) {
		// The low byte is the primary SQLite code, even for extended errors.
		switch sqliteErr.Code() & 0xff {
		case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
			return ErrBusy
		case sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB:
			return ErrSchema
		}
	}
	return dbError(err)
}
