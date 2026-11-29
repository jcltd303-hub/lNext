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
