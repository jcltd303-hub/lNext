package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type Comparison struct {
	Added   int64 `json:"added"`
	Removed int64 `json:"removed"`
	Shared  int64 `json:"shared"`
}

type PruneResult struct {
	Runs         int64 `json:"runs_removed"`
	Observations int64 `json:"observations_removed"`
}

func requireRun(ctx context.Context, tx *sql.Tx, id int64) error {
	var found int64
	err := tx.QueryRowContext(ctx, "SELECT id FROM runs WHERE id = ?", id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("run %d does not exist", id)
	}
	return err
}

// Compare compares the sets of byte-identical observations in two saved runs.
func Compare(ctx context.Context, path string, before, after int64) (Comparison, error) {
	db, err := open(path, false)
	if err != nil {
		return Comparison{}, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Comparison{}, err
	}
	defer tx.Rollback()
	if err := ensureVersion(ctx, tx, false); err != nil {
		return Comparison{}, err
	}
	for _, id := range []int64{before, after} {
		if err := requireRun(ctx, tx, id); err != nil {
			return Comparison{}, err
		}
	}
	var result Comparison
	err = tx.QueryRowContext(ctx, `
WITH previous AS (SELECT observation_id AS id FROM run_observations WHERE run_id = ?),
     current AS (SELECT observation_id AS id FROM run_observations WHERE run_id = ?)
SELECT
    (SELECT count(*) FROM (SELECT id FROM current EXCEPT SELECT id FROM previous)),
    (SELECT count(*) FROM (SELECT id FROM previous EXCEPT SELECT id FROM current)),
    (SELECT count(*) FROM (SELECT id FROM previous INTERSECT SELECT id FROM current));
`, before, after).Scan(&result.Added, &result.Removed, &result.Shared)
	return result, err
}

// Prune removes runs older than the cutoff and observations no retained run uses.
func Prune(ctx context.Context, path string, cutoff time.Time) (PruneResult, error) {
	if _, err := os.Stat(path); err != nil {
		return PruneResult{}, err
	}
	db, err := open(path, true)
	if err != nil {
		return PruneResult{}, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return PruneResult{}, err
	}
	defer tx.Rollback()
	if err := ensureVersion(ctx, tx, false); err != nil {
		return PruneResult{}, err
	}
	// Stored timestamps have second precision. A fractional cutoff follows
	// the stored second, so include rows at that second.
	if cutoff.Nanosecond() != 0 {
		cutoff = cutoff.Truncate(time.Second).Add(time.Second)
	}
	at := cutoff.UTC().Format("2006-01-02 15:04:05")
	if _, err := tx.ExecContext(ctx, `
DELETE FROM run_observations WHERE run_id IN (SELECT id FROM runs WHERE imported_at < ?)
`, at); err != nil {
		return PruneResult{}, err
	}
	runs, err := tx.ExecContext(ctx, "DELETE FROM runs WHERE imported_at < ?", at)
	if err != nil {
		return PruneResult{}, err
	}
	observations, err := tx.ExecContext(ctx, `
DELETE FROM observations WHERE id NOT IN (SELECT observation_id FROM run_observations)
`)
	if err != nil {
		return PruneResult{}, err
	}
	var result PruneResult
	if result.Runs, err = runs.RowsAffected(); err != nil {
		return PruneResult{}, err
	}
	if result.Observations, err = observations.RowsAffected(); err != nil {
		return PruneResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return PruneResult{}, err
	}
	return result, nil
}

// Snapshot creates a consistent SQLite copy at a previously absent destination.
func Snapshot(ctx context.Context, source, destination string) error {
	db, err := open(source, false)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	err = ensureVersion(ctx, tx, false)
	closeErr := tx.Rollback()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	file, err := os.CreateTemp(filepath.Dir(destination), ".l9-snapshot-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Close(); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", file.Name()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Creating a hard link publishes without replacing an existing destination.
	return os.Link(file.Name(), destination)
}
