package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const configLimit = 64 << 10

// Config values use the same validation path as command-line values.
type config struct {
	Input          *string `json:"input"`
	Output         *string `json:"output"`
	MaxRecordBytes *int    `json:"max_record_bytes"`
	Malformed      *string `json:"malformed"`
}

func applyConfig(f *flag.FlagSet, path string, lookup func(string) (string, bool)) error {
	provided := make(map[string]bool)
	f.Visit(func(option *flag.Flag) {
		provided[option.Name] = true
	})
	if !provided["config"] {
		if envPath, ok := lookup("L9NEXT_CONFIG"); ok {
			path = envPath
		}
	}
	var defaults config
	if path != "" {
		if err := readConfig(path, &defaults); err != nil {
			return fmt.Errorf("config %q: %w", path, err)
		}
	}
	settings := []struct {
		flag, env string
		fileValue *string
		aliases   []string
	}{
		{"input", "L9NEXT_INPUT", defaults.Input, []string{"s", "source-file"}},
		{"output", "L9NEXT_OUTPUT", defaults.Output, []string{"f", "target-file"}},
		{"malformed", "L9NEXT_MALFORMED", defaults.Malformed, nil},
		{"max-record-bytes", "L9NEXT_MAX_RECORD_BYTES", decimalString(defaults.MaxRecordBytes), nil},
	}
	for _, setting := range settings {
		explicit := provided[setting.flag]
		for _, alias := range setting.aliases {
			explicit = explicit || provided[alias]
		}
		if explicit {
			continue
		}
		value, ok := lookup(setting.env)
		if !ok && setting.fileValue != nil {
			value, ok = *setting.fileValue, true
		}
		if ok {
			if err := f.Set(setting.flag, value); err != nil {
				return fmt.Errorf("setting %s: %w", setting.flag, err)
			}
		}
	}
	return nil
}

func decimalString(value *int) *string {
	if value == nil {
		return nil
	}
	text := fmt.Sprint(*value)
	return &text
}

func readConfig(path string, out *config) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, configLimit+1))
	if err != nil {
		return err
	}
	if len(data) > configLimit {
		return errors.New("config exceeds 64 KiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var decoded *config
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	if decoded == nil {
		return errors.New("expected a config object")
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("expected a single config object")
	}
	*out = *decoded
	return nil
}
