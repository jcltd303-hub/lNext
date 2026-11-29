// Package enrich enriches saved events with compiled offline parsers.
package enrich

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"l9next/internal/codec"
	"l9next/internal/inventory"
	"l9next/internal/schema"
	"l9next/internal/stream"
)

const field = "l9next_enrichment"

// Plugin reads an isolated copy of the input and returns JSON metadata.
// Plugins are compiled in and must perform offline processing only.
type Plugin interface {
	Name() string
	Enrich(schema.Event) (json.RawMessage, error)
}

// Lookup returns a built-in parser by name.
func Lookup(name string) (Plugin, error) {
	plugin := certificateDomains{}
	if name == plugin.Name() {
		return plugin, nil
	}
	return nil, fmt.Errorf("unknown offline plugin %q", name)
}

// Run adds plugin output to the event's extension object.
func Run(r io.Reader, w io.Writer, opts stream.Options, plugin Plugin) error {
	enc := json.NewEncoder(w)
	return codec.ReadL9(r, opts, func(event schema.Event) error {
		if err := apply(event, plugin); err != nil {
			return err
		}
		return enc.Encode(event)
	})
}

func apply(event schema.Event, plugin Plugin) error {
	output := make(schema.Event)
	if raw, exists := event[field]; exists {
		parsed, err := schema.Parse(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		output = parsed
	}
	name := plugin.Name()
	if _, exists := output[name]; exists {
		return fmt.Errorf("%s.%s already exists", field, name)
	}
	isolated := make(schema.Event, len(event))
	for key, raw := range event {
		isolated[key] = bytes.Clone(raw)
	}
	value, err := plugin.Enrich(isolated)
	if err != nil {
		return fmt.Errorf("plugin %s: %w", name, err)
	}
	if !json.Valid(value) {
		return errors.New("plugin returned invalid JSON")
	}
	output[name] = value
	raw, err := json.Marshal(output)
	if err != nil {
		return err
	}
	event[field] = raw
	return nil
}

type certificateDomains struct{}

func (certificateDomains) Name() string { return "certificate-domains" }

func (certificateDomains) Enrich(event schema.Event) (json.RawMessage, error) {
	names, err := inventory.Domains(event)
	if err != nil {
		return nil, err
	}
	domains := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if name != "" {
			domains = append(domains, name)
		}
	}
	slices.Sort(domains)
	return json.Marshal(slices.Compact(domains))
}
