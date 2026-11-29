package enrich

import (
	"encoding/json"
	"errors"
	"testing"

	"l9next/internal/schema"
)

type mutatingPlugin struct{ err error }

func (mutatingPlugin) Name() string { return "fixture" }

func (p mutatingPlugin) Enrich(event schema.Event) (json.RawMessage, error) {
	event["host"][1] = 'X'
	delete(event, "ip")
	return json.RawMessage(`true`), p.err
}

func TestPluginIsolation(t *testing.T) {
	event := schema.Event{"host": json.RawMessage(`"example.test"`), "ip": json.RawMessage(`"192.0.2.4"`)}
	fail := errors.New("fixture failure")
	if err := apply(event, mutatingPlugin{fail}); !errors.Is(err, fail) || event[field] != nil {
		t.Fatalf("got %v with output %s", err, event[field])
	}
	if err := apply(event, mutatingPlugin{}); err != nil {
		t.Fatal(err)
	}
	if event.String("host") != "example.test" || event.String("ip") != "192.0.2.4" ||
		string(event[field]) != `{"fixture":true}` {
		t.Fatalf("got %v", event)
	}
	if err := apply(event, mutatingPlugin{}); err == nil {
		t.Fatal("expected a collision to preserve existing metadata")
	}
}
