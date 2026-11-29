// Package identify probes discovered ports for service, TLS/JARM and HTTP details.
package identify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"time"

	"l9next/internal/schema"
)

// IdentifyJob represents a single identification target.
type IdentifyJob struct {
	IP   string
	Port string
}

// IdentifyConfig holds configuration for the identify stage.
type IdentifyConfig struct {
	MaxThreads int
	DeepHTTP   bool
	HTTPPath   string
	Timeout    time.Duration
	Context    context.Context
	ActiveJARM bool
}

// Identifier performs service identification.
type Identifier struct {
	config IdentifyConfig
}

// NewIdentifier creates a new identifier with the given configuration.
func NewIdentifier(config IdentifyConfig) *Identifier {
	return &Identifier{config: config}
}

// Identify runs identification on the given jobs and calls the callback for each result.
func (i *Identifier) Identify(jobs []IdentifyJob, visitor func(event schema.Event) error) error {
	for _, job := range jobs {
		if i.config.Context != nil {
			select {
			case <-i.config.Context.Done():
				return i.config.Context.Err()
			default:
			}
		}
		event := i.probe(job)
		if err := visitor(event); err != nil {
			return err
		}
	}
	return nil
}

func rawString(s string) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}

func rawValue(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// probe inspects a single ip:port and returns an identify event.
func (i *Identifier) probe(job IdentifyJob) schema.Event {
	addr := net.JoinHostPort(job.IP, job.Port)
	timeout := i.config.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	ev := schema.Event{
		"event_type": rawString("identify"),
		"ip":         rawString(job.IP),
		"port":       rawString(job.Port),
		"protocol":   rawString("tcp"),
	}

	// TLS/JARM-style fingerprint: capture negotiated version, cipher and cert.
	useTLS := false
	tlsConn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		useTLS = true
		state := tlsConn.ConnectionState()
		_ = tlsConn.Close()
		ssl := map[string]any{
			"detected":     true,
			"enabled":      true,
			"version":      tlsVersionName(state.Version),
			"cypher_suite": tls.CipherSuiteName(state.CipherSuite),
		}
		if len(state.PeerCertificates) > 0 {
			c := state.PeerCertificates[0]
			ssl["certificate"] = map[string]any{
				"cn":          c.Subject.CommonName,
				"domain":      c.DNSNames,
				"issuer_name": c.Issuer.String(),
				"not_before":  c.NotBefore,
				"not_after":   c.NotAfter,
			}
		}
		ev["ssl"] = rawValue(ssl)
		ev["protocol"] = rawString("https")
	}

	// HTTP probe to capture status/server banner and trigger web plugins.
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	path := i.config.HTTPPath
	if path == "" {
		path = "/"
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx := i.config.Context
	if ctx == nil {
		ctx = context.Background()
	}
	req, reqErr := http.NewRequestWithContext(ctx, "GET", scheme+"://"+addr+path, nil)
	if reqErr == nil {
		req.Header.Set("User-Agent", "l9next-identify/0.1")
		if resp, doErr := client.Do(req); doErr == nil {
			server := resp.Header.Get("Server")
			_ = resp.Body.Close()
			ev["http"] = rawValue(map[string]any{
				"status": resp.StatusCode,
				"server": server,
			})
			if !useTLS {
				ev["protocol"] = rawString("http")
			}
			if server != "" {
				ev["service"] = rawValue(map[string]any{
					"software": map[string]any{"name": server},
				})
			}
		}
	}

	return ev
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return "unknown"
	}
}
