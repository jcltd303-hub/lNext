package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"l9next/internal/stream"
)

func TestImportDeduplicateAndExport(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "inventory ? #.sqlite")
	record := `  {"unknown":{"number":9007199254740993}} `
	first, err := Import(ctx, path, strings.NewReader(record+"\n\n"+record+"\n"), stream.Options{})
	if err != nil || first.Records != 2 || first.New != 1 {
		t.Fatalf("first import = %+v, %v", first, err)
	}
	second, err := Import(ctx, path, strings.NewReader("{}\n"+record), stream.Options{})
	if err != nil || second.Records != 2 || second.New != 1 || second.RunID == first.RunID {
		t.Fatalf("second import = %+v, %v", second, err)
	}
	for id, want := range map[int64]string{0: record + "\n{}\n", first.RunID: record + "\n" + record + "\n", second.RunID: "{}\n" + record + "\n"} {
		var out bytes.Buffer
		if err := Export(ctx, path, id, &out); err != nil || out.String() != want {
			t.Fatalf("export %d = %q, %v, want %q", id, &out, err, want)
		}
	}
}

func TestImportRollback(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "inventory.sqlite")
	initial, err := Import(ctx, path, strings.NewReader("{}"), stream.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Import(ctx, path, strings.NewReader("{\"new\":true}\ninvalid"), stream.Options{})
	if err == nil {
		t.Fatal("expected malformed input failure")
	}
	var out bytes.Buffer
	if err := Export(ctx, path, 0, &out); err != nil || out.String() != "{}\n" {
		t.Fatalf("export = %q, %v", &out, err)
	}
	if err := Export(ctx, path, initial.RunID+1, &out); err == nil {
		t.Fatal("failed run should not be visible")
	}
}

func TestExportDoesNotCreateDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.sqlite")
	var out bytes.Buffer
	if err := Export(context.Background(), path, 0, &out); err == nil {
		t.Fatal("expected missing database error")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("stat = %v", err)
	}
}
