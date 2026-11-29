package codec

import (
	"bytes"
	"io"
	"l9next/internal/schema"
	"l9next/internal/stream"
	"strconv"
	"strings"
	"testing"
)

const fixture = `{"ip":"192.0.2.1","port":"443","extension":{"a":1},"ssl":{"certificate":{"domain":["b.example","a.example","b.example"]}}}
{"ip":"192.0.2.2","port":21,"ssl":null}`

func TestNormalize(t *testing.T) {
	Normalize, _ := Conversion("l9", "l9", stream.Options{})
	var b bytes.Buffer
	if err := Normalize(strings.NewReader(fixture), &b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"extension":{"a":1}`) {
		t.Fatal(b.String())
	}
}
func TestHostports(t *testing.T) {
	Hostports, _ := Conversion("hostport", "l9", stream.Options{})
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
	if ReadL9(strings.NewReader("null"), stream.Options{}, func(schema.Event) error { return nil }) == nil {
		t.Fatal("null accepted")
	}
}
func FuzzRead(f *testing.F) {
	f.Add(fixture)
	f.Add("null")
	f.Fuzz(func(t *testing.T, s string) {
		_ = ReadL9(strings.NewReader(s), stream.Options{}, func(schema.Event) error { return nil })
	})
}

func TestL9ToHostport(t *testing.T) {
	convert, err := Conversion("l9", "hostport", stream.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input string
		want  string
	}{
		{`{"host":"example.test","ip":"192.0.2.1","port":"080"}`, "example.test:080\n"},
		{`{"ip":"2001:db8::1","port":"80"}`, "[2001:db8::1]:80\n"},
		{`{"ip":"2001:db8::1","port":80}`, ""},
		{`{"host":"bad\nname","port":"80"}`, ""},
		{`{"port":"80"}`, ""},
	} {
		var out bytes.Buffer
		err := convert(strings.NewReader(tc.input), &out)
		if (err != nil) != (tc.want == "") || out.String() != tc.want {
			t.Errorf("%s: got %q, %v; want %q", tc.input, &out, err, tc.want)
		}
	}
}

func BenchmarkNormalize(b *testing.B) {
	const record = `{"ip":"192.0.2.1","port":"443","ssl":{"certificate":{"domain":["example.test"]}},"unknown":{"x":[1,2,3]}}` + "\n"
	convert, err := Conversion("l9", "l9", stream.Options{})
	if err != nil {
		b.Fatal(err)
	}
	for _, size := range []int{100, 10000} {
		input := strings.Repeat(record, size)
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(input)))
			for i := 0; i < b.N; i++ {
				if err := convert(strings.NewReader(input), io.Discard); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
