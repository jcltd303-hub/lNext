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

func readHostport(r io.Reader, visit func(schema.Event) error) error {
	return stream.Lines(r, 64<<10, func(record []byte) error {
		line := strings.TrimSpace(string(record))
		if line == "" || strings.HasPrefix(line, "#") {
			return nil
		}
		host, port, err := net.SplitHostPort(line)
		if err != nil {
			return err
		}
		if !validEndpoint(host, port) {
			return errors.New("invalid endpoint")
		}
		key := "host"
		if net.ParseIP(host) != nil {
			key = "ip"
		}
		hostJSON, _ := json.Marshal(host)
		portJSON, _ := json.Marshal(port)
		return visit(schema.Event{key: hostJSON, "port": portJSON})
	})
}

func writeHostport(w io.Writer) func(schema.Event) error {
	return func(event schema.Event) error {
		host := event.String("host")
		if host == "" {
			host = event.String("ip")
		}
		port := event.String("port")
		if !validEndpoint(host, port) || strings.ContainsAny(host, "[]\r\n") {
			return errors.New("expected an unbracketed host or IP and a string port from 1 to 65535")
		}
		record := net.JoinHostPort(host, port) + "\n"
		n, err := io.WriteString(w, record)
		if err == nil && n != len(record) {
			return io.ErrShortWrite
		}
		return err
	}
}

func validEndpoint(host, port string) bool {
	number, err := strconv.Atoi(port)
	return err == nil && host != "" && number >= 1 && number <= 65535
}
