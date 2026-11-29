// Package inventory processes existing service observations without network access.
package inventory

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"l9next/internal/codec"
	"l9next/internal/schema"
	"l9next/internal/stream"
)

func Domains(e schema.Event) ([]string, error) {
	var tls struct {
		Certificate struct {
			Domain []string `json:"domain"`
		} `json:"certificate"`
	}
	if b, ok := e["ssl"]; ok {
		if err := json.Unmarshal(b, &tls); err != nil {
			return nil, err
		}
	}
	return tls.Certificate.Domain, nil
}
func Port(e schema.Event) string {
	if v := e.String("port"); v != "" {
		return v
	}
	return string(e["port"])
}
func Extract(r io.Reader, w io.Writer, opts stream.Options, unique bool) error {
	seen := map[string]bool{}
	err := codec.ReadL9(r, opts, func(e schema.Event) error {
		ds, err := Domains(e)
		if err != nil {
			return err
		}
		for _, d := range ds {
			if d == "" {
				continue
			}
			if unique {
				seen[d] = true
			} else {
				if _, err := fmt.Fprintln(w, d); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if unique {
		keys := make([]string, 0, len(seen))
		for d := range seen {
			keys = append(keys, d)
		}
		sort.Strings(keys)
		for _, d := range keys {
			if _, err := fmt.Fprintln(w, d); err != nil {
				return err
			}
		}
	}
	return nil
}
func Report(r io.Reader, w io.Writer, opts stream.Options) error {
	counts := map[string]int{}
	n := 0
	err := codec.ReadL9(r, opts, func(e schema.Event) error {
		n++
		p := Port(e)
		if p == "" {
			p = "unknown"
		}
		counts[p]++
		return nil
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Events int            `json:"events"`
		Ports  map[string]int `json:"ports"`
	}{n, counts})
}
func Certificates(r io.Reader, w io.Writer, opts stream.Options) error {
	enc := json.NewEncoder(w)
	return codec.ReadL9(r, opts, func(e schema.Event) error {
		var tls map[string]json.RawMessage
		if b, ok := e["ssl"]; ok {
			if err := json.Unmarshal(b, &tls); err != nil {
				return err
			}
		}
		c, ok := tls["certificate"]
		if !ok || string(c) == "null" {
			return nil
		}
		out := schema.Event{"certificate": c}
		for _, k := range []string{"ip", "host", "port"} {
			if v, ok := e[k]; ok {
				out[k] = v
			}
		}
		return enc.Encode(out)
	})
}
