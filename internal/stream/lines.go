// Package stream provides bounded line processing and staged file output.
package stream

import (
	"bufio"
	"fmt"
	"io"
)

// Lines visits each physical line in order, with a scanner buffer bounded by limit.
func Lines(r io.Reader, limit int, visit func([]byte) error) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, min(64<<10, limit)), limit)
	line := 1
	for ; scanner.Scan(); line++ {
		if err := visit(scanner.Bytes()); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("line %d: %w", line, err)
	}
	return nil
}
