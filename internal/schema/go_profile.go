package schema

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"strconv"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed l9-go.schema.json
var goProfile []byte

var compileGoProfile = sync.OnceValues(func() (*jsonschema.Schema, error) {
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(goProfile))
	if err != nil {
		return nil, err
	}
	const resource = "urn:l9next:l9-go-profile"
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource(resource, document); err != nil {
		return nil, err
	}
	return compiler.Compile(resource)
})

// AdaptGoProfile converts a legacy positive integral port to a string and
// validates known fields against the pinned Go wire schema.
func AdaptGoProfile(event Event) error {
	if port := event["port"]; len(port) != 0 && port[0] >= '0' && port[0] <= '9' {
		if value, err := strconv.ParseUint(string(port), 10, 16); err == nil && value != 0 {
			event["port"], _ = json.Marshal(strconv.FormatUint(value, 10))
		}
	}
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	profile, err := compileGoProfile()
	if err != nil {
		return err
	}
	return profile.Validate(value)
}
