package codec

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"

	"l9next/internal/schema"
	"l9next/internal/stream"
)

func readHostport(r io.Reader, opts stream.Options, visit func(schema.Event) error) error {
	return stream.DecodeLines(r, opts, 64<<10, func(record []byte) (schema.Event, bool, error) {
		line := strings.TrimSpace(string(record))
		if line == "" || strings.HasPrefix(line, "#") {
			return nil, false, nil
		}
		host, port, err := net.SplitHostPort(line)
		if err != nil {
			return nil, false, err
		}
		if !validEndpoint(host, port) {
			return nil, false, errors.New("invalid endpoint")
		}
		key := "host"
		if net.ParseIP(host) != nil {
			key = "ip"
		}
		hostJSON, _ := json.Marshal(host)
		portJSON, _ := json.Marshal(port)
		return schema.Event{key: hostJSON, "port": portJSON}, true, nil
	}, visit)
}

func writeHostport(w io.Writer) func(schema.Event) error {
	return func(event schema.Event) error {
		host, port, err := outputEndpoint(event)
		if err != nil {
			return err
		}
		return writeLine(w, net.JoinHostPort(host, port))
	}
}

func outputEndpoint(event schema.Event) (string, string, error) {
	host := event.String("host")
	if host == "" {
		host = event.String("ip")
	}
	port := event.String("port")
	if !validEndpoint(host, port) || strings.ContainsAny(host, "[]\r\n") {
		return "", "", errors.New("expected an unbracketed host or IP and a string port from 1 to 65535")
	}
	return host, port, nil
}

func writeLine(w io.Writer, line string) error {
	record := line + "\n"
	n, err := io.WriteString(w, record)
	if err == nil && n != len(record) {
		return io.ErrShortWrite
	}
	return err
}

func validEndpoint(host, port string) bool {
	number, err := strconv.Atoi(port)
	return err == nil && host != "" && number >= 1 && number <= 65535
}
