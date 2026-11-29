package store

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"l9next/internal/stream"
)

func TestStorageMaintenanceAndModels(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "inventory.sqlite")
	event := `{"event_type":"leak","ip":"192.0.2.4","port":"443","ssl":{"certificate":{"domain":["example.test",1]}}}`
	initial, err := Import(ctx, path, strings.NewReader("{}\n"+event), stream.Options{})
	if err != nil {
		t.Fatal(err)
	}
	later, err := Import(ctx, path, strings.NewReader(event+"\n"+event+"\n{\"new\":true}"), stream.Options{})
	if err != nil {
		t.Fatal(err)
	}
	comparison, err := Compare(ctx, path, initial.RunID, later.RunID)
	if err != nil || comparison != (Comparison{Added: 1, Removed: 1, Shared: 1}) {
		t.Fatalf("compare = %+v, %v", comparison, err)
	}

	db, err := open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range []string{"assets", "services", "certificates", "domains", "findings"} {
		var count int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+view).Scan(&count); err != nil || count != 1 {
			t.Fatalf("%s count = %d, %v", view, count, err)
		}
	}
	if _, err := db.ExecContext(ctx, "UPDATE runs SET imported_at = '2000-01-01 00:00:00' WHERE id = ?", initial.RunID); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	backup := filepath.Join(dir, "backup.sqlite")
	if err := Snapshot(ctx, path, backup); err != nil {
		t.Fatal(err)
	}
	if err := Snapshot(ctx, path, backup); err == nil {
		t.Fatal("expected backup to preserve an existing destination")
	}
	result, err := Prune(ctx, path, time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || result != (PruneResult{Runs: 1, Observations: 1}) {
		t.Fatalf("prune = %+v, %v", result, err)
	}
	restored := filepath.Join(dir, "restored.sqlite")
	if err := Snapshot(ctx, backup, restored); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Export(ctx, restored, initial.RunID, &out); err != nil || out.String() != "{}\n"+event+"\n" {
		t.Fatalf("restored = %q, %v", &out, err)
	}

	if _, err := Prune(ctx, path, time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	last, err := Import(ctx, path, strings.NewReader("{}"), stream.Options{})
	if err != nil || last.RunID <= later.RunID {
		t.Fatalf("last run = %+v, %v", last, err)
	}
}

func TestMigratesExistingVersionOne(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "inventory.sqlite")
	db, err := open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, migration+" INSERT INTO runs(id) VALUES (50);"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	run, err := Import(ctx, path, strings.NewReader("{}"), stream.Options{})
	if err != nil || run.RunID != 51 {
		t.Fatalf("run = %+v, %v", run, err)
	}
}
