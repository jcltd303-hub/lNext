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
	"l9":       {read: ReadL9, write: writeL9},
	"hostport": {read: readHostport, write: writeHostport},
}

// Conversion resolves codec directions before the caller opens any files.
func Conversion(from, to string, opts stream.Options) (func(io.Reader, io.Writer) error, error) {
	input, output := formats[from], formats[to]
	if input.read == nil || output.write == nil || (from == "hostport" && to == "hostport") {
		return nil, fmt.Errorf("unsupported conversion")
	}
	return func(r io.Reader, w io.Writer) error {
		return input.read(r, opts, output.write(w))
	}, nil
}

func writeL9(w io.Writer) func(schema.Event) error {
	enc := json.NewEncoder(w)
	return func(event schema.Event) error { return enc.Encode(event) }
}
