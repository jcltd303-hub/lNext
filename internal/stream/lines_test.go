package stream

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestDecodeLinesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	parse := func(record []byte) (string, bool, error) { return string(record), true, nil }
	var visited []string
	err := DecodeLines(strings.NewReader("first\nsecond\n"), Options{Context: ctx}, 32, parse, func(record string) error {
		visited = append(visited, record)
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(visited, []string{"first"}) {
		t.Fatalf("visited %v, got %v", visited, err)
	}
}

func TestDecodeLinesVisitorFailure(t *testing.T) {
	failure := errors.New("write failed")
	opts := Options{OnMalformed: func(err error) error {
		t.Errorf("visitor failure passed to malformed handler: %v", err)
		return nil
	}}
	parse := func(record []byte) (string, bool, error) { return string(record), true, nil }
	err := DecodeLines(strings.NewReader("event\n"), opts, 32, parse, func(string) error { return failure })
	if !errors.Is(err, failure) || err.Error() != "line 1: write failed" {
		t.Fatalf("got %v", err)
	}
}
