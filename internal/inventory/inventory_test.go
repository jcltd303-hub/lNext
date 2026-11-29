package inventory

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"l9next/internal/stream"
)

const fixture = `{"ip":"192.0.2.1","port":"443","extension":{"a":1},"ssl":{"certificate":{"domain":["b.example","a.example","b.example"]}}}
{"ip":"192.0.2.2","port":21,"ssl":null}`

func TestDomains(t *testing.T) {
	var b bytes.Buffer
	if err := Extract(strings.NewReader(fixture), &b, stream.Options{}, true); err != nil || b.String() != "a.example\nb.example\n" {
		t.Fatalf("%v %s", err, b.String())
	}
}
func TestReport(t *testing.T) {
	var b bytes.Buffer
	if err := Report(strings.NewReader(fixture), &b, stream.Options{}, "json"); err != nil {
		t.Fatal(err)
	}
	var r struct {
		Events int
		Ports  map[string]int
	}
	if err := json.Unmarshal(b.Bytes(), &r); err != nil || r.Events != 2 || r.Ports["443"] != 1 || r.Ports["21"] != 1 {
		t.Fatalf("%v %v", err, r)
	}
}
func TestCertificates(t *testing.T) {
	var b bytes.Buffer
	if err := Certificates(strings.NewReader(fixture), &b, stream.Options{}); err != nil || strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("%v %s", err, b.String())
	}
}
