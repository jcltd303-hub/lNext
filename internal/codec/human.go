package codec

import (
	"fmt"
	"io"
	"strings"
	"unicode"

	"l9next/internal/schema"
)

func writeHuman(w io.Writer) func(schema.Event) error {
	return func(event schema.Event) error {
		enabled, err := sslEnabled(event)
		if err != nil {
			return err
		}
		field := func(key string) string {
			return cleanText(event.String(key), false)
		}
		return writeLine(w, fmt.Sprintf(
			"Found %s at %s (%s) on port %s PROTO:%s SSL:%t\n%.1024s\n",
			field("event_type"), field("ip"), field("host"), field("port"),
			field("protocol"), enabled, cleanText(event.String("summary"), true),
		))
	}
}

func cleanText(value string, multiline bool) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && !(multiline && (r == '\n' || r == '\t')) {
			return -1
		}
		return r
	}, value)
}
