// Package store persists raw observations in a versioned, local SQLite database.
package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/embed"

	"l9next/internal/schema"
	"l9next/internal/stream"
)

const version = 2
const applicationID = 0x4c394e58 // L9NX

const migration = `
CREATE TABLE runs (
    id INTEGER PRIMARY KEY,
    imported_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE observations (
    id INTEGER PRIMARY KEY,
    digest BLOB UNIQUE NOT NULL CHECK(length(digest) = 32),
    payload BLOB NOT NULL
);
CREATE TABLE run_observations (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    position INTEGER NOT NULL,
    observation_id INTEGER NOT NULL REFERENCES observations(id),
    PRIMARY KEY(run_id, position)
) WITHOUT ROWID;
PRAGMA application_id = 0x4c394e58;
PRAGMA user_version = 1;`

type ImportResult struct {
	RunID   int64 `json:"run_id"`
	Records int64 `json:"records"`
	New     int64 `json:"new_observations"`
}

func open(path string, writable bool) (*sql.DB, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if writable {
		file, err := os.OpenFile(absolute, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			if err := file.Close(); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	uriPath := filepath.ToSlash(absolute)
	if filepath.VolumeName(absolute) != "" && !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	uri := url.URL{Scheme: "file", Path: uriPath}
	params := url.Values{"mode": {"ro"}, "_pragma": {"busy_timeout(5000)", "foreign_keys(1)"}}
	if writable {
		params.Set("mode", "rw")
		params.Set("_txlock", "immediate")
	}
	uri.RawQuery = params.Encode()
	return sql.Open("sqlite3", uri.String())
}

func ensureVersion(ctx context.Context, tx *sql.Tx, initialize bool) error {
	var found int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&found); err != nil {
		return err
	}
	var application int
	if err := tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&application); err != nil {
		return err
	}
	if application != 0 && application != applicationID {
		return errors.New("database belongs to another application")
	}
	if (found == version || (found == 1 && !initialize)) && application == applicationID {
		return nil
	}
	if found == 0 && initialize {
		var occupied bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*')").Scan(&occupied); err != nil {
			return err
		}
		if occupied {
			return errors.New("database already contains tables or other SQLite objects")
		}
		if _, err := tx.ExecContext(ctx, migration); err != nil {
			return err
		}
		found, application = 1, applicationID
	}
	if found == 1 && application == applicationID && initialize {
		_, err := tx.ExecContext(ctx, modelMigration)
		return err
	}
	return fmt.Errorf("unsupported database schema version %d", found)
}

// Import commits the run and all valid input rows in one transaction.
func Import(ctx context.Context, path string, r io.Reader, opts stream.Options) (ImportResult, error) {
	db, err := open(path, true)
	if err != nil {
		return ImportResult{}, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return ImportResult{}, err
	}
	defer tx.Rollback()
	if err := ensureVersion(ctx, tx, true); err != nil {
		return ImportResult{}, err
	}
	var runID int64
	if err := tx.QueryRowContext(ctx, "UPDATE run_sequence SET last_id = last_id + 1 WHERE singleton = 1 RETURNING last_id").Scan(&runID); err != nil {
		return ImportResult{}, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO runs(id) VALUES (?)", runID); err != nil {
		return ImportResult{}, err
	}
	result := ImportResult{RunID: runID}
	insert, err := tx.PrepareContext(ctx, "INSERT INTO observations(digest, payload) VALUES (?, ?) ON CONFLICT(digest) DO NOTHING")
	if err != nil {
		return ImportResult{}, err
	}
	defer insert.Close()
	link, err := tx.PrepareContext(ctx, "INSERT INTO run_observations SELECT ?, ?, id FROM observations WHERE digest = ?")
	if err != nil {
		return ImportResult{}, err
	}
	defer link.Close()

	opts.Context = ctx
	err = stream.DecodeLines(r, opts, 16<<20, func(line []byte) ([]byte, bool, error) {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, false, nil
		}
		_, err := schema.Parse(line)
		return line, true, err
	}, func(line []byte) error {
		digest := sha256.Sum256(line)
		row, err := insert.ExecContext(ctx, digest[:], line)
		if err != nil {
			return err
		}
		added, err := row.RowsAffected()
		if err != nil {
			return err
		}
		if _, err := link.ExecContext(ctx, runID, result.Records+1, digest[:]); err != nil {
			return err
		}
		result.New += added
		result.Records++
		return nil
	})
	if err != nil {
		return ImportResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return ImportResult{}, err
	}
	return result, nil
}

// Export writes raw observations in ID order, or in input order for one run.
func Export(ctx context.Context, path string, runID int64, w io.Writer) error {
	db, err := open(path, false)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ensureVersion(ctx, tx, false); err != nil {
		return err
	}
	query := "SELECT payload FROM observations ORDER BY id"
	var args []any
	if runID != 0 {
		if err := requireRun(ctx, tx, runID); err != nil {
			return err
		}
		query = "SELECT payload FROM run_observations JOIN observations ON observations.id = observation_id WHERE run_id = ? ORDER BY position"
		args = append(args, runID)
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return err
		}
		record := append(payload, '\n')
		written, err := w.Write(record)
		if err != nil {
			return err
		}
		if written != len(record) {
			return io.ErrShortWrite
		}
	}
	return rows.Err()
}
