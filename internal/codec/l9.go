package codec

import (
	"bytes"
	"io"

	"l9next/internal/schema"
	"l9next/internal/stream"
)

// ReadL9 reads one JSON object per nonblank line.
func ReadL9(r io.Reader, visit func(schema.Event) error) error {
	return stream.Lines(r, 16<<20, func(line []byte) error {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil
		}
		event, err := schema.Parse(line)
		if err != nil {
			return err
		}
		return visit(event)
	})
}
