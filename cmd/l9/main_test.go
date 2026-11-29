package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	var b bytes.Buffer
	if e := run([]string{"domains", "--unique"}, strings.NewReader(`{"ssl":{"certificate":{"domain":["example.org","example.org"]}}}`), &b, &b); e != nil || b.String() != "example.org\n" {
		t.Fatalf("%v %q", e, b.String())
	}
}
func TestAtomicOutput(t *testing.T) {
	p := filepath.Join(t.TempDir(), "output")
	if e := os.WriteFile(p, []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	var b bytes.Buffer
	if e := run([]string{"normalize", "--output", p}, strings.NewReader("{}\ninvalid"), &b, &b); e == nil {
		t.Fatal("expected error")
	}
	v, e := os.ReadFile(p)
	if e != nil || string(v) != "original" {
		t.Fatalf("%v %s", e, v)
	}
}

func TestStreamPolicies(t *testing.T) {
	var stdout, stderr bytes.Buffer
	input := "\n{\"label\":\"café\"}\nnull\n{\"port\":443}\n"
	if err := run([]string{"normalize", "--malformed", "skip"}, strings.NewReader(input), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "{\"label\":\"café\"}\n{\"port\":443}\n" || stderr.String() != "line 3: expected object\n" {
		t.Fatalf("stdout %q, stderr %q", &stdout, &stderr)
	}
}

func TestOversizedInputKeepsDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "output")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	args := []string{"normalize", "--output", path, "--max-record-bytes", "16", "--malformed", "skip"}
	err := run(args, strings.NewReader("{}\n"+strings.Repeat(" ", 17)), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "line 2:") {
		t.Fatalf("got %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "original" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestTransformAlias(t *testing.T) {
	got := convertFixture(t, []byte("example.test:80\n"), "transform", "-i", "hostport", "-o", "l9")
	if string(got) != "{\"host\":\"example.test\",\"port\":\"80\"}\n" {
		t.Fatalf("got %q", got)
	}
}
