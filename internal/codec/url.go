package codec

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"

	"l9next/internal/schema"
	"l9next/internal/stream"
)

func readURL(r io.Reader, opts stream.Options, visit func(schema.Event) error) error {
	return stream.DecodeLines(r, opts, 64<<10, parseURL, visit)
}

func parseURL(record []byte) (schema.Event, bool, error) {
	line := strings.TrimSpace(string(record))
	if line == "" {
		return nil, false, nil
	}
	u, err := url.Parse(line)
	if err != nil {
		// A parse error can contain the original URL, including userinfo.
		return nil, false, errors.New("invalid URL syntax")
	}
	if u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, false, errors.New("expected HTTP(S) URL without userinfo")
	}
	host, port := u.Hostname(), u.Port()
	transports := []string{"tcp", "http"}
	if u.Scheme == "https" {
		transports = []string{"tcp", "tls", "http"}
		if port == "" {
			port = "443"
		}
	} else if port == "" {
		port = "80"
	}
	if !validEndpoint(host, port) {
		return nil, false, errors.New("invalid URL endpoint")
	}
	event := endpointEvent(host, port, u.Scheme)
	event["transport"], _ = json.Marshal(transports)
	event["http"], _ = json.Marshal(map[string]string{"url": u.RequestURI(), "root": u.Path})
	event["ssl"], _ = json.Marshal(map[string]bool{"enabled": u.Scheme == "https"})
	return event, true, nil
}

func writeURL(w io.Writer) func(schema.Event) error {
	return func(event schema.Event) error {
		host, port, err := outputEndpoint(event)
		if err != nil {
			return err
		}
		if strings.ContainsAny(host, " /@?#\\\t") {
			return errors.New("invalid URL host")
		}
		enabled, err := sslEnabled(event)
		if err != nil {
			return err
		}
		scheme := "http"
		if enabled {
			scheme = "https"
		}
		u := url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port)}
		return writeLine(w, u.String())
	}
}

func sslEnabled(event schema.Event) (bool, error) {
	var ssl struct {
		Enabled bool `json:"enabled"`
	}
	if value, ok := event["ssl"]; ok {
		if err := json.Unmarshal(value, &ssl); err != nil {
			return false, err
		}
	}
	return ssl.Enabled, nil
}
