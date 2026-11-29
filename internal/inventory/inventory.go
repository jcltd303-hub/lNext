// Package inventory processes existing service observations without network access.
package inventory

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
)

type Event map[string]json.RawMessage

func Read(r io.Reader, fn func(Event) error) error {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 65536), 16<<20)
	for n := 1; s.Scan(); n++ {
		if strings.TrimSpace(s.Text()) == "" {
			continue
		}
		var e Event
		if err := json.Unmarshal(s.Bytes(), &e); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if e == nil {
			return fmt.Errorf("line %d: expected object", n)
		}
		if err := fn(e); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
	}
	return s.Err()
}
func Domains(e Event) ([]string, error) {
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
func String(e Event, k string) string { var v string; _ = json.Unmarshal(e[k], &v); return v }
func Port(e Event) string {
	if v := String(e, "port"); v != "" {
		return v
	}
	return string(e["port"])
}
func Hostports(r io.Reader, w io.Writer) error {
	s := bufio.NewScanner(r)
	enc := json.NewEncoder(w)
	for n := 1; s.Scan(); n++ {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		h, p, err := net.SplitHostPort(line)
		if err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		pn, err := strconv.Atoi(p)
		if err != nil || pn < 1 || pn > 65535 || h == "" {
			return fmt.Errorf("line %d: invalid endpoint", n)
		}
		key := "host"
		if net.ParseIP(h) != nil {
			key = "ip"
		}
		if err = enc.Encode(map[string]string{key: h, "port": p}); err != nil {
			return err
		}
	}
	return s.Err()
}
func Extract(r io.Reader, w io.Writer, unique bool) error {
	seen := map[string]bool{}
	err := Read(r, func(e Event) error {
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
func Normalize(r io.Reader, w io.Writer) error {
	enc := json.NewEncoder(w)
	return Read(r, func(e Event) error { return enc.Encode(e) })
}
func Report(r io.Reader, w io.Writer) error {
	counts := map[string]int{}
	n := 0
	err := Read(r, func(e Event) error {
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
func Certificates(r io.Reader, w io.Writer) error {
	enc := json.NewEncoder(w)
	return Read(r, func(e Event) error {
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
		out := Event{"certificate": c}
		for _, k := range []string{"ip", "host", "port"} {
			if v, ok := e[k]; ok {
				out[k] = v
			}
		}
		return enc.Encode(out)
	})
}
