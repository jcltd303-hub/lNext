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

func TestSavedTextCodecReferences(t *testing.T) {
	for _, format := range []string{"url", "nmap", "masscan"} {
		t.Run(format, func(t *testing.T) {
			from := fixture(t, format+".txt")
			reference := fixture(t, format+".reference.jsonl")
			got := jsonRecords(t, convertFixture(t, from, "convert", "--from", format))
			want := jsonRecords(t, reference)
			if len(got) != len(want) {
				t.Fatalf("got %d events, want %d", len(got), len(want))
			}
			for i, event := range got {
				keys := []string{"host", "port", "protocol"}
				if want[i]["ip"] != "" {
					keys = append(keys, "ip")
				}
				if format == "url" {
					keys = append(keys, "transport")
					for field, subfields := range map[string][]string{"http": {"url", "root"}, "ssl": {"enabled"}} {
						for _, key := range subfields {
							if event[field].(map[string]any)[key] != want[i][field].(map[string]any)[key] {
								t.Errorf("event %d %s.%s differs", i+1, field, key)
							}
						}
					}
				}
				for _, key := range keys {
					if !reflect.DeepEqual(event[key], want[i][key]) {
						t.Errorf("event %d %s = %v, want %v", i+1, key, event[key], want[i][key])
					}
				}
			}
			output := convertFixture(t, reference, "convert", "--from", "l9", "--to", format)
			if expected := fixture(t, "l9-"+format+".reference.txt"); !bytes.Equal(output, expected) {
				t.Errorf("got %q, want %q", output, expected)
			}
		})
	}
}

func TestNmapMultiport(t *testing.T) {
	input := "Host: 192.0.2.9 (host.test)\tStatus: Up\n" +
		"Host: 192.0.2.9 (host.test)\tPorts: 443/open/tcp////, 80/closed/tcp////, 53/open/udp////\tIgnored State: filtered\n"
	output := jsonRecords(t, convertFixture(t, []byte(input), "convert", "--from", "nmap"))
	if len(output) != 2 || output[0]["port"] != "443" || output[1]["port"] != "53" {
		t.Fatalf("got %v", output)
	}
}

func TestURLRejectsUserinfo(t *testing.T) {
	for _, input := range []string{"https://user:secret@example.test", "https://user:secret@example.test:bad"} {
		var output bytes.Buffer
		err := run([]string{"convert", "--from", "url"}, bytes.NewBufferString(input), &output, &output)
		if err == nil || bytes.Contains([]byte(err.Error()), []byte("secret")) || output.Len() != 0 {
			t.Fatal("expected a URL error without userinfo in output")
		}
	}
}

func TestSavedJSONCodecReferences(t *testing.T) {
	for _, format := range []string{"dnsx", "sx"} {
		t.Run(format, func(t *testing.T) {
			from := fixture(t, format+".jsonl")
			got := jsonRecords(t, convertFixture(t, from, "convert", "--from", format))
			want := jsonRecords(t, fixture(t, format+".reference.jsonl"))
			if len(got) != len(want) {
				t.Fatalf("%d records, expected %d", len(got), len(want))
			}
			for i, record := range got {
				keys := []string{"event_type", "ip", "host"}
				if format == "sx" {
					keys = []string{"event_type", "event_source", "ip", "port", "vendor"}
				}
				for _, key := range keys {
					if !reflect.DeepEqual(record[key], want[i][key]) {
						t.Errorf("record %d %s = %v, want %v", i, key, record[key], want[i][key])
					}
				}
				if _, ok := record["time"]; ok || want[i]["time"] != "<generated>" {
					t.Fatal("unexpected generated time behavior")
				}
			}
			if format == "sx" && got[0]["mac"] != "02:00:00:00:00:08" {
				t.Fatal("expected SX import to retain the MAC")
			}
			event := bytes.SplitN(fixture(t, "hostport.reference.jsonl"), []byte("\n"), 2)[0]
			out := jsonRecords(t, convertFixture(t, event, "convert", "--from", "l9", "--to", format))
			reference := jsonRecords(t, fixture(t, "l9-"+format+".reference.jsonl"))
			if format == "dnsx" {
				if reference[0]["timestamp"] != "0001-01-01T00:00:00Z" {
					t.Fatal("expected the upstream DNS timestamp default")
				}
				delete(reference[0], "timestamp")
			}
			if !reflect.DeepEqual(out, reference) {
				t.Fatalf("got %v, want %v", out, reference)
			}
		})
	}
}

func TestHumanReference(t *testing.T) {
	got := convertFixture(t, fixture(t, "human-input.jsonl"), "convert", "--from", "l9", "--to", "human")
	if want := fixture(t, "l9-human.reference.txt"); !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestGoSchemaAdapter(t *testing.T) {
	input := fixture(t, "schema-input.jsonl")
	adapted := jsonRecords(t, convertFixture(t, input, "normalize", "--schema", "l9-go"))
	want := jsonRecords(t, input)
	want[2]["port"] = "443"
	if !reflect.DeepEqual(adapted, want) {
		t.Fatalf("adapted events = %v, expected %v", adapted, want)
	}
	goRecords := jsonRecords(t, fixture(t, "go-schema.reference.jsonl"))
	if goRecords[2]["accepted"] != false {
		t.Fatal("expected pinned Go to reject a legacy numeric port without adaptation")
	}
	convertFixture(t, fixture(t, "hostport.reference.jsonl"), "normalize", "--schema", "l9-go")
}

func TestGoSchemaRejectsWrongKnownTypes(t *testing.T) {
	for _, input := range []string{
		`{"port":65536}`, `{"port":443.1}`, `{"http":{"header":{"X-Fixture":1}}}`,
		`{"ssl":{"certificate":{"domain":"example.test"}}}`, `{"time":"not-a-timestamp"}`,
	} {
		var stdout, stderr bytes.Buffer
		err := run([]string{"normalize", "--schema", "l9-go"}, bytes.NewBufferString(input), &stdout, &stderr)
		if err == nil || stdout.Len() != 0 {
			t.Errorf("expected schema failure for %s, got %v and %q", input, err, &stdout)
		}
	}
}
