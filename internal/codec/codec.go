// Package codec converts offline observation formats through a shared event contract.
package codec

import (
	"encoding/json"
	"fmt"
	"io"

	"l9next/internal/schema"
	"l9next/internal/stream"
)

type format struct {
	read  func(io.Reader, stream.Options, func(schema.Event) error) error
	write func(io.Writer) func(schema.Event) error
}

var formats = map[string]format{
	"dnsx":  {read: readDNSX, write: writeDNSX},
	"sx":    {read: readSX, write: writeSX},
	"human": {write: writeHuman},
	"url":   {read: readURL, write: writeURL},
	"nmap": {read: readNmap, write: func(w io.Writer) func(schema.Event) error {
		return discoveryWriter(w, "Host: %s () Ports: %s/open/%s////")
	}},
	"masscan": {read: readMasscan, write: func(w io.Writer) func(schema.Event) error {
		return discoveryWriter(w, "Discovered open port %[2]s/%[3]s on %[1]s")
	}},
	"l9":       {read: ReadL9, write: writeL9},
	"hostport": {read: readHostport, write: writeHostport},
}

// Conversion resolves codec directions before the caller opens any files.
func Conversion(from, to string, opts stream.Options) (func(io.Reader, io.Writer) error, error) {
	input, output := formats[from], formats[to]
	if input.read == nil || output.write == nil || (from != "l9" && to != "l9") {
		return nil, fmt.Errorf("not yet implemented conversion")
	}
	return func(r io.Reader, w io.Writer) error {
		return input.read(r, opts, output.write(w))
	}, nil
}

func writeL9(w io.Writer) func(schema.Event) error {
	enc := json.NewEncoder(w)
	return func(event schema.Event) error { return enc.Encode(event) }
}
