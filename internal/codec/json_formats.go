package codec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"

	"l9next/internal/schema"
	"l9next/internal/stream"
)

type dnsRecord struct {
	Host  string   `json:"host,omitempty"`
	A     []string `json:"a"`
	CNAME []string `json:"cname,omitempty"`
}

type sxRecord struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Vendor string `json:"vendor"`
	Port   int    `json:"port"`
	Scan   string `json:"scan"`
}

func decodeJSON[T any](line []byte) (*T, bool, error) {
	if len(bytes.TrimSpace(line)) == 0 {
		return nil, false, nil
	}
	var value *T
	if err := json.Unmarshal(line, &value); err != nil {
		return nil, false, err
	}
	if value == nil {
		return nil, false, errors.New("expected object")
	}
	return value, true, nil
}

func readDNSX(r io.Reader, opts stream.Options, visit func(schema.Event) error) error {
	return stream.DecodeLines(r, opts, 16<<20, func(line []byte) (*dnsRecord, bool, error) {
		record, present, err := decodeJSON[dnsRecord](line)
		if err != nil || !present {
			return record, present, err
		}
		if len(record.A) > 10000/(len(record.CNAME)+1) {
			return nil, false, errors.New("DNS record yields more than 10000 observations")
		}
		if record.Host == "" && len(record.A) > 0 {
			return nil, false, errors.New("DNS A record has no host")
		}
		for _, ip := range record.A {
			if net.ParseIP(ip).To4() == nil {
				return nil, false, errors.New("invalid DNS A address")
			}
		}
		for _, alias := range record.CNAME {
			if alias == "" {
				return nil, false, errors.New("empty DNS alias")
			}
		}
		return record, true, nil
	}, func(record *dnsRecord) error {
		hosts := append([]string{record.Host}, record.CNAME...)
		for _, ip := range record.A {
			for _, host := range hosts {
				event := stringFields(map[string]string{"event_type": "resolve", "ip": ip, "host": host})
				if err := visit(event); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func writeDNSX(w io.Writer) func(schema.Event) error {
	encoder := json.NewEncoder(w)
	return func(event schema.Event) error {
		ip := event.String("ip")
		if net.ParseIP(ip).To4() == nil {
			return errors.New("expected an IPv4 address for DNS A output")
		}
		return encoder.Encode(dnsRecord{Host: event.String("host"), A: []string{ip}})
	}
}

func readSX(r io.Reader, opts stream.Options, visit func(schema.Event) error) error {
	return stream.DecodeLines(r, opts, 16<<20, func(line []byte) (schema.Event, bool, error) {
		record, present, err := decodeJSON[sxRecord](line)
		if err != nil || !present {
			return nil, present, err
		}
		if net.ParseIP(record.IP) == nil || record.Port < 0 || record.Port > 65535 {
			return nil, false, errors.New("invalid SX endpoint")
		}
		scan := record.Scan
		if scan == "" {
			scan = "arpscan"
		}
		source := "sx-" + scan
		event := stringFields(map[string]string{
			"event_type": scan, "event_source": source, "ip": record.IP,
			"port": strconv.Itoa(record.Port), "vendor": record.Vendor,
		})
		if record.MAC != "" {
			event["mac"], _ = json.Marshal(record.MAC)
		}
		event["event_pipeline"], _ = json.Marshal([]string{source})
		return event, true, nil
	}, visit)
}

func writeSX(w io.Writer) func(schema.Event) error {
	encoder := json.NewEncoder(w)
	return func(event schema.Event) error {
		port, err := strconv.Atoi(event.String("port"))
		if err != nil || port < 0 || port > 65535 {
			return errors.New("expected an SX string port from 0 to 65535")
		}
		return encoder.Encode(sxRecord{
			IP: event.String("ip"), MAC: event.String("mac"), Vendor: event.String("vendor"),
			Port: port, Scan: event.String("event_type"),
		})
	}
}

func stringFields(values map[string]string) schema.Event {
	event := make(schema.Event, len(values))
	for key, value := range values {
		event[key], _ = json.Marshal(value)
	}
	return event
}
