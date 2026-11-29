// Package store persists raw observations in a versioned, local SQLite database.
package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"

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

const scanMigration = `
CREATE TABLE IF NOT EXISTS scan_versions (
    id INTEGER PRIMARY KEY,
    version INTEGER NOT NULL UNIQUE,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scanned_ips (
    id INTEGER PRIMARY KEY,
    version INTEGER NOT NULL,
    ip TEXT NOT NULL,
    scanned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(version, ip)
);
CREATE INDEX IF NOT EXISTS idx_scanned_ips_version ON scanned_ips(version);
CREATE INDEX IF NOT EXISTS idx_scanned_ips_ip ON scanned_ips(ip);`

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
	uri := url.URL{Path: filepath.ToSlash(absolute)}
	params := url.Values{"mode": {"ro"}, "_pragma": {"busy_timeout(5000)", "foreign_keys(1)"}}
	if writable {
		params.Set("mode", "rw")
		params.Set("_txlock", "immediate")
	}
	return sql.Open("sqlite3", "file:"+uri.EscapedPath()+"?"+params.Encode())
}

// OpenWritable opens a writable SQLite database.
func OpenWritable(path string) (*sql.DB, error) {
	return open(path, true)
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
	return fmt.Errorf("not yet implemented database schema version %d", found)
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

// EnsureScanSchema creates the scan version tracking tables if they don't exist.
func EnsureScanSchema(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ensureVersion(ctx, tx, true); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, scanMigration); err != nil {
		return err
	}
	return tx.Commit()
}

// GetOrCreateScanVersion returns the current scan version, creating it if needed.
// If version is 0, it returns the max existing version + 1.
func GetOrCreateScanVersion(ctx context.Context, db *sql.DB, requested int64) (int64, error) {
	var maxVer int64
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM scan_versions").Scan(&maxVer); err != nil {
		return 0, err
	}
	if requested > 0 {
		if requested <= maxVer {
			return requested, nil
		}
	}
	newVer := maxVer + 1
	if requested > 0 {
		newVer = requested
	}
	_, err := db.ExecContext(ctx, "INSERT INTO scan_versions(version) VALUES (?)", newVer)
	if err != nil {
		return 0, err
	}
	return newVer, nil
}

// GetScannedIPs returns the set of IPs already scanned for a given version.
func GetScannedIPs(ctx context.Context, db *sql.DB, version int64) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT ip FROM scanned_ips WHERE version = ?", version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		ips = append(ips, ip)
	}
	return ips, rows.Err()
}

// MarkScanned records that an IP has been scanned for a given version.
func MarkScanned(ctx context.Context, db *sql.DB, version int64, ip string) error {
	_, err := db.ExecContext(ctx, "INSERT OR IGNORE INTO scanned_ips(version, ip) VALUES (?, ?)", version, ip)
	return err
}

// SetScanVersion sets the current scan version.
func SetScanVersion(ctx context.Context, db *sql.DB, version int64) error {
	_, err := db.ExecContext(ctx, "INSERT OR IGNORE INTO scan_versions(version) VALUES (?)", version)
	return err
}

// ImportScan imports scan results into the database as observations.
func ImportScan(ctx context.Context, db *sql.DB, version int64, targetIP string, events []schema.Event) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ensureVersion(ctx, tx, true); err != nil {
		return err
	}

	// Create a run entry
	var runID int64
	if err := tx.QueryRowContext(ctx, "UPDATE run_sequence SET last_id = last_id + 1 WHERE singleton = 1 RETURNING last_id").Scan(&runID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO runs(id) VALUES (?)", runID); err != nil {
		return err
	}

	insert, err := tx.PrepareContext(ctx, "INSERT INTO observations(digest, payload) VALUES (?, ?) ON CONFLICT(digest) DO NOTHING")
	if err != nil {
		return err
	}
	defer insert.Close()

	link, err := tx.PrepareContext(ctx, "INSERT INTO run_observations SELECT ?, ?, id FROM observations WHERE digest = ?")
	if err != nil {
		return err
	}
	defer link.Close()

	// Mark IP as scanned
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO scanned_ips(version, ip) VALUES (?, ?)", version, targetIP); err != nil {
		return err
	}

	position := 0
	for _, ev := range events {
		data, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		digest := sha256.Sum256(data)
		result, err := insert.ExecContext(ctx, digest[:], data)
		if err != nil {
			return err
		}
		rowsAffected, _ := result.RowsAffected()
		if rowsAffected > 0 {
			position++
			if _, err := link.ExecContext(ctx, runID, position, digest[:]); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}
