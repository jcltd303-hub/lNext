package inventory

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const fixture = `{"ip":"192.0.2.1","port":"443","extension":{"a":1},"ssl":{"certificate":{"domain":["b.example","a.example","b.example"]}}}
{"ip":"192.0.2.2","port":21,"ssl":null}`

func TestDomains(t *testing.T) {
	var b bytes.Buffer
	if err := Extract(strings.NewReader(fixture), &b, true); err != nil || b.String() != "a.example\nb.example\n" {
		t.Fatalf("%v %s", err, b.String())
	}
}
func TestNormalize(t *testing.T) {
	var b bytes.Buffer
	if err := Normalize(strings.NewReader(fixture), &b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"extension":{"a":1}`) {
		t.Fatal(b.String())
	}
}
func TestHostports(t *testing.T) {
	var b bytes.Buffer
	if err := Hostports(strings.NewReader("192.0.2.1:443\n[2001:db8::1]:21\n"), &b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "2001:db8::1") {
		t.Fatal(b.String())
	}
	if Hostports(strings.NewReader("host:0"), &b) == nil {
		t.Fatal("invalid port accepted")
	}
}
func TestMalformed(t *testing.T) {
	if Read(strings.NewReader("null"), func(Event) error { return nil }) == nil {
		t.Fatal("null accepted")
	}
}
func TestReport(t *testing.T) {
	var b bytes.Buffer
	if err := Report(strings.NewReader(fixture), &b); err != nil {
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
	if err := Certificates(strings.NewReader(fixture), &b); err != nil || strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("%v %s", err, b.String())
	}
}
func FuzzRead(f *testing.F) {
	f.Add(fixture)
	f.Add("null")
	f.Fuzz(func(t *testing.T, s string) { _ = Read(strings.NewReader(s), func(Event) error { return nil }) })
}
