package codec

import (
	"bytes"
	"io"

	"l9next/internal/schema"
	"l9next/internal/stream"
)

// ReadL9 reads one JSON object per nonblank line.
func ReadL9(r io.Reader, opts stream.Options, visit func(schema.Event) error) error {
	return stream.DecodeLines(r, opts, 16<<20, func(line []byte) (schema.Event, bool, error) {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, false, nil
		}
		event, err := schema.Parse(line)
		return event, true, err
	}, visit)
}
