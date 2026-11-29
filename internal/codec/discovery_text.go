package codec

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"l9next/internal/schema"
	"l9next/internal/stream"
)

// endpointEvent creates the shared endpoint projection used by the text readers.
func endpointEvent(host, port, protocol string) schema.Event {
	event := make(schema.Event, 4)
	event["host"], _ = json.Marshal(host)
	event["port"], _ = json.Marshal(port)
	event["protocol"], _ = json.Marshal(protocol)
	if ip := net.ParseIP(host); ip != nil {
		event["ip"], _ = json.Marshal(ip.String())
	}
	return event
}

func readNmap(r io.Reader, opts stream.Options, visit func(schema.Event) error) error {
	return stream.DecodeLines(r, opts, 64<<10, parseNmap, func(events []schema.Event) error {
		for _, event := range events {
			if err := visit(event); err != nil {
				return err
			}
		}
		return nil
	})
}

func parseNmap(record []byte) ([]schema.Event, bool, error) {
	line := strings.TrimSpace(string(record))
	if line == "" || strings.HasPrefix(line, "#") {
		return nil, false, nil
	}
	prefix, ports, present := strings.Cut(line, "Ports:")
	fields := strings.Fields(prefix)
	if len(fields) < 2 || fields[0] != "Host:" {
		return nil, false, errors.New("expected grepable Nmap Host line")
	}
	if !present {
		return nil, false, nil
	}
	// The Ports column ends at the next tab-delimited grepable column.
	ports, _, _ = strings.Cut(strings.TrimLeft(ports, " \t"), "\t")
	var events []schema.Event
	for _, entry := range strings.Split(ports, ",") {
		parts := strings.SplitN(strings.TrimSpace(entry), "/", 4)
		if len(parts) < 3 || !validEndpoint(fields[1], parts[0]) || !transport(parts[2]) {
			return nil, false, errors.New("invalid Nmap port entry")
		}
		if parts[1] == "open" {
			events = append(events, endpointEvent(fields[1], parts[0], parts[2]))
		}
	}
	return events, true, nil
}

func readMasscan(r io.Reader, opts stream.Options, visit func(schema.Event) error) error {
	return stream.DecodeLines(r, opts, 64<<10, func(record []byte) (schema.Event, bool, error) {
		line := strings.TrimSpace(string(record))
		if line == "" || strings.HasPrefix(line, "#") {
			return nil, false, nil
		}
		fields := strings.Fields(line)
		if len(fields) != 6 || fields[0] != "Discovered" || fields[1] != "open" || fields[2] != "port" || fields[4] != "on" {
			return nil, false, errors.New("expected Masscan discovery message")
		}
		host := strings.TrimSuffix(fields[5], "[]")
		port, protocol, _ := strings.Cut(fields[3], "/")
		if !validEndpoint(host, port) || !transport(protocol) {
			return nil, false, errors.New("invalid Masscan port entry")
		}
		return endpointEvent(host, port, protocol), true, nil
	}, visit)
}

func discoveryWriter(w io.Writer, pattern string) func(schema.Event) error {
	return func(event schema.Event) error {
		host, port, err := outputEndpoint(event)
		if err != nil {
			return err
		}
		protocol := event.String("protocol")
		if protocol == "" {
			protocol = "tcp"
		}
		if strings.ContainsAny(host, " \t") || !transport(protocol) {
			return errors.New("expected a single host and TCP, UDP or SCTP protocol")
		}
		return writeLine(w, fmt.Sprintf(pattern, host, port, protocol))
	}
}

func transport(value string) bool {
	return value == "tcp" || value == "udp" || value == "sctp"
}
