// Package stream provides bounded line processing and staged file output.
package stream

import (
	"bufio"
	"context"
	"fmt"
	"io"
)

// Options applies to one input stream. A zero Limit uses the codec default.
type Options struct {
	Context     context.Context
	Limit       int
	OnMalformed func(error) error
	Counters    *Counters
}

// Counters accumulate metrics for one stream.
type Counters struct {
	Read     int64 `json:"records_read"`
	Accepted int64 `json:"records_accepted"`
	Skipped  int64 `json:"records_skipped"`
}

// DecodeLines parses bounded records and visits each accepted one in order.
// Parse errors can be skipped. Read and visitor errors always stop processing.
func DecodeLines[T any](r io.Reader, opts Options, defaultLimit int, parse func([]byte) (T, bool, error), visit func(T) error) error {
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	limit := opts.Limit
	if limit == 0 {
		limit = defaultLimit
	}
	if limit < 0 {
		return fmt.Errorf("record limit must be positive")
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, min(64<<10, limit)), limit)
	for line := 1; ; line++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !scanner.Scan() {
			if err := scanner.Err(); err != nil {
				return fmt.Errorf("line %d: %w", line, err)
			}
			return ctx.Err()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		value, present, err := parse(scanner.Bytes())
		if opts.Counters != nil && (present || err != nil) {
			opts.Counters.Read++
		}
		if err != nil {
			err = fmt.Errorf("line %d: %w", line, err)
			if opts.OnMalformed == nil {
				return err
			}
			if err := opts.OnMalformed(err); err != nil {
				return err
			}
			if opts.Counters != nil {
				opts.Counters.Skipped++
			}
			continue
		}
		if present {
			if err := visit(value); err != nil {
				return fmt.Errorf("line %d: %w", line, err)
			}
			if opts.Counters != nil {
				opts.Counters.Accepted++
			}
		}
	}
}
