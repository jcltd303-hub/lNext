// Package schema defines the loss-preserving event contract used by l9next.
package schema

import (
	"encoding/json"
	"errors"
)

// Event is a JSON object whose values retain their original JSON types.
type Event map[string]json.RawMessage

// Parse decodes a single event object.
func Parse(record []byte) (Event, error) {
	var event Event
	if err := json.Unmarshal(record, &event); err != nil {
		return nil, err
	}
	if event == nil {
		return nil, errors.New("expected object")
	}
	return event, nil
}

// String returns the named string field, or the empty string for other types.
func (e Event) String(key string) string {
	var value string
	_ = json.Unmarshal(e[key], &value)
	return value
}
