package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "upstream", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func convertFixture(t *testing.T, input []byte, args ...string) []byte {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if err := run(args, bytes.NewReader(input), &stdout, &stderr); err != nil {
		t.Fatalf("%v: %v (%s)", args, err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected diagnostics: %s", &stderr)
	}
	return stdout.Bytes()
}

func jsonRecords(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	var records []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var record map[string]any
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.UseNumber()
		if err := decoder.Decode(&record); err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	return records
}

func TestHostportReference(t *testing.T) {
	actual := jsonRecords(t, convertFixture(t, fixture(t, "hostport.txt"), "convert"))
	want := jsonRecords(t, fixture(t, "hostport.reference.jsonl"))
	if len(actual) != len(want) {
		t.Fatalf("got %d records, reference emitted %d", len(actual), len(want))
	}
	for i, record := range want {
		endpoint := map[string]any{"port": record["port"]}
		for _, key := range []string{"ip", "host"} {
			if record[key] != "" {
				endpoint[key] = record[key]
			}
		}
		if !reflect.DeepEqual(actual[i], endpoint) {
			t.Fatalf("record %d = %v, want endpoint %v", i+1, actual[i], endpoint)
		}
	}
}

func TestHostportReferenceDeviations(t *testing.T) {
	lines := bytes.Split(bytes.TrimSpace(fixture(t, "hostport-deviations.txt")), []byte("\n"))
	ref := jsonRecords(t, fixture(t, "hostport-deviations.reference.jsonl"))
	if len(lines) != 4 || len(ref) != len(lines) {
		t.Fatal("expected four deviation fixtures")
	}
	actual := jsonRecords(t, convertFixture(t, lines[0], "convert"))
	if actual[0]["ip"] != "2001:0DB8:0:0::5" || ref[0]["ip"] != "2001:db8::5" {
		t.Fatal("expected l9next to retain the original IPv6 spelling")
	}
	for i, port := range []string{"443", "https", "65536"} {
		if ref[i+1]["port"] != port {
			t.Fatalf("reference record %d did not accept port %s", i+2, port)
		}
		var out bytes.Buffer
		err := run([]string{"convert"}, bytes.NewReader(lines[i+1]), &out, &out)
		if err == nil {
			t.Fatalf("expected l9next to reject %q", lines[i+1])
		}
	}
}

func TestSchemaReferenceDeviations(t *testing.T) {
	input := fixture(t, "schema-input.jsonl")
	actual := jsonRecords(t, convertFixture(t, input, "normalize"))
	if want := jsonRecords(t, input); !reflect.DeepEqual(actual, want) {
		t.Fatalf("normalized records = %v, want %v", actual, want)
	}
	goRecords := jsonRecords(t, fixture(t, "go-schema.reference.jsonl"))
	goEvent := goRecords[0]["event"].(map[string]any)
	cert := goEvent["ssl"].(map[string]any)["certificate"].(map[string]any)
	if goEvent["extension"] != nil || cert["extension"] != nil || goRecords[2]["accepted"] != false {
		t.Fatal("Go reference must discard extensions and reject a numeric port")
	}
	if !reflect.DeepEqual(goRecords[1]["event"], goRecords[3]["event"]) {
		// The second record includes an explicit empty tags slice.
		nullEvent := goRecords[1]["event"].(map[string]any)
		emptyEvent := goRecords[3]["event"].(map[string]any)
		if !reflect.DeepEqual(nullEvent["tags"], []any{}) || emptyEvent["tags"] != nil {
			t.Fatal("expected empty tags to differ from omitted tags")
		}
		delete(nullEvent, "tags")
		delete(emptyEvent, "tags")
		if !reflect.DeepEqual(nullEvent, emptyEvent) {
			t.Fatal("expected explicit nulls to serialize like omitted fields")
		}
	}
	python := jsonRecords(t, fixture(t, "python-schema.reference.jsonl"))
	pythonEvent := python[0]["event"].(map[string]any)
	for _, key := range []string{"extension", "transport"} {
		if _, ok := pythonEvent[key]; ok {
			t.Fatalf("Python reference serialized %s", key)
		}
	}
	if pythonEvent["port"] != actual[0]["port"] ||
		python[2]["accepted"] != false || python[3]["accepted"] != false {
		t.Fatal("unexpected Python string, null, or missing port behavior")
	}
}

func TestL9ToHostportReference(t *testing.T) {
	out := convertFixture(t, fixture(t, "hostport.reference.jsonl"), "convert", "--from", "l9", "--to", "hostport")
	if want := fixture(t, "l9-hostport.reference.txt"); !bytes.Equal(out, want) {
		t.Fatalf("got %q, want %q", out, want)
	}
}
