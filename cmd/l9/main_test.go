package main

import (
	"bytes"
	"encoding/json"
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

func TestConfigPrecedence(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, []byte(`{"input":"unused","malformed":"skip","max_record_bytes":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("L9NEXT_CONFIG", configPath)
	t.Setenv("L9NEXT_INPUT", "also-unused")
	t.Setenv("L9NEXT_MAX_RECORD_BYTES", "64")
	t.Setenv("L9NEXT_MALFORMED", "invalid")
	t.Setenv("L9NEXT_OUTPUT", "-")
	var stdout, stderr bytes.Buffer
	err := run([]string{"transform", "-s", "-", "--malformed", "skip"}, strings.NewReader("bad\nexample.test:80\n"), &stdout, &stderr)
	if err != nil || stdout.String() != "{\"host\":\"example.test\",\"port\":\"80\"}\n" ||
		!strings.HasPrefix(stderr.String(), "line 1:") {
		t.Fatalf("stdout %q, stderr %q, err %v", &stdout, &stderr, err)
	}
}

func TestConfigRejectsInvalidDocuments(t *testing.T) {
	for _, input := range []string{`{"unknown":true}`, `{}{}`, `null`, strings.Repeat(" ", configLimit+1)} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		err := run([]string{"normalize", "--config", path}, strings.NewReader("{}"), &stdout, &stderr)
		if err == nil || stdout.Len() != 0 {
			t.Fatalf("expected config failure, got %v and %q", err, &stdout)
		}
	}
}

func TestSQLiteCLI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.sqlite")
	events := []byte("{\"private\":true}\n")
	result := jsonRecords(t, convertFixture(t, events, "import", "--db", path))
	if len(result) != 1 || result[0]["records"].(json.Number) != "1" {
		t.Fatalf("got %v", result)
	}
	out := convertFixture(t, nil, "export", "--db", path)
	if !bytes.Equal(out, events) {
		t.Fatalf("got %q, want %q", out, events)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"export", "--db", path, "--output", path}, strings.NewReader(""), &stdout, &stderr); err == nil {
		t.Fatal("expected database and export destination conflict")
	}
}

func TestReportFormatsRedactEventValues(t *testing.T) {
	input := []byte("{\"port\":\"0443\",\"ip\":\"192.0.2.4\",\"secret\":\"fixture token\"}\n" +
		"{\"port\":443}\n{\"port\":\"=formula<script>\"}\n")
	csv := convertFixture(t, input, "report", "--format", "csv")
	if want := "port,events\n443,2\nunknown,1\n"; string(csv) != want {
		t.Fatalf("got %q, want %q", csv, want)
	}
	html := string(convertFixture(t, input, "report", "--format", "html"))
	if !strings.Contains(html, "Total observations: 3") ||
		!strings.Contains(html, "<th scope=\"row\">443</th><td>2</td>") ||
		strings.Contains(html, "fixture token") || strings.Contains(html, "<script>") ||
		strings.Contains(html, "192.0.2.4") {
		t.Fatalf("unexpected HTML report: %s", html)
	}
}

func TestEnrichAndMetrics(t *testing.T) {
	input := strings.NewReader(`{"ssl":{"certificate":{"domain":["Example.test.","example.test","other.test"]}},"unknown":true}` + "\nnull\n")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"enrich", "--malformed", "skip", "--metrics"}, input, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	got := jsonRecords(t, stdout.Bytes())
	enrichment := got[0]["l9next_enrichment"].(map[string]any)["certificate-domains"].([]any)
	if len(enrichment) != 2 || enrichment[0] != "example.test" || enrichment[1] != "other.test" || got[0]["unknown"] != true {
		t.Fatalf("got %v", got)
	}
	diagnostics, metrics, _ := bytes.Cut(stderr.Bytes(), []byte("\n"))
	summary := jsonRecords(t, metrics)[0]
	if string(diagnostics) != "line 2: expected object" || summary["records_read"] != json.Number("2") ||
		summary["records_accepted"] != json.Number("1") || summary["records_skipped"] != json.Number("1") ||
		summary["status"] != "ok" {
		t.Fatalf("unexpected diagnostics: %s", &stderr)
	}
}
