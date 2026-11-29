package codec

import (
	"bytes"
	"io"

	"l9next/internal/schema"
	"l9next/internal/stream"
)

// NormalizeGo applies the Go wire profile and writes one JSON object per line.
func NormalizeGo(r io.Reader, w io.Writer, opts stream.Options) error {
	return readL9(r, opts, schema.AdaptGoProfile, writeL9(w))
}

// ReadL9 reads one JSON object per nonblank line.
func ReadL9(r io.Reader, opts stream.Options, visit func(schema.Event) error) error {
	return readL9(r, opts, nil, visit)
}

func readL9(r io.Reader, opts stream.Options, adapt func(schema.Event) error, visit func(schema.Event) error) error {
	return stream.DecodeLines(r, opts, 16<<20, func(line []byte) (schema.Event, bool, error) {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, false, nil
		}
		event, err := schema.Parse(line)
		if err == nil && adapt != nil {
			err = adapt(event)
		}
		return event, true, err
	}, visit)
}
