// Package discover provides target parsing, port parsing, and scanning capabilities.
// This file contains the common scanner implementation.
package discover

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"

	"l9next/internal/schema"
)

// ErrRawUnsupported is returned when raw SYN scanning is requested but the
// running build/binary cannot perform it (e.g. missing CAP_NET_RAW / root).
var ErrRawUnsupported = errors.New("raw SYN scanning is not supported in this build")

const (
	tcpSyn   = 0x02
	tcpAck   = 0x10
	tcpRst   = 0x04
	tcpSynAck = tcpSyn | tcpAck
)

// Scanner performs port scanning on targets.
type Scanner struct {
	Ports              []int
	RateLimit          int
	SourcePort         int
	Timeout            time.Duration
	DisableRecommended bool
	Blocklist          *NoScan
	MaxGoroutines      int
	Context            context.Context
	Targets            []Target
	UseRawSockets      bool
	Interface          string
}

// NewScanner creates a new scanner with the given configuration.
func NewScanner(config DiscoverConfig) *Scanner {
	return &Scanner{
		Ports:              config.Ports,
		RateLimit:          config.RateLimit,
		SourcePort:         config.SourcePort,
		Timeout:            config.Timeout,
		DisableRecommended: config.DisableRecommended,
		Blocklist:          config.Blocklist,
		MaxGoroutines:      config.MaxGoroutines,
		Context:            config.Context,
		Targets:            config.Targets,
		UseRawSockets:      config.UseRawSockets,
		Interface:          config.Interface,
	}
}

// Scan runs the scan pipeline with a bounded worker pool and optional global
// rate limit, then invokes visitor sequentially for each open port found.
func (s *Scanner) Scan(visitor func(event schema.Event) error) error {
	if s.UseRawSockets {
		return s.scanRaw(visitor)
	}
	return s.scanConnect(visitor)
}

// scanConnect runs a TCP connect scan with a bounded worker pool and optional
// global rate limit, then invokes visitor sequentially for each open port found.
func (s *Scanner) scanConnect(visitor func(event schema.Event) error) error {
	ctx := s.Context
	if ctx == nil {
		ctx = context.Background()
	}

	concurrency := s.MaxGoroutines
	if concurrency <= 0 {
		concurrency = 64
	}

	var ticker *time.Ticker
	var tickCh <-chan time.Time
	if s.RateLimit > 0 {
		interval := time.Second / time.Duration(s.RateLimit)
		if interval <= 0 {
			interval = time.Nanosecond
		}
		ticker = time.NewTicker(interval)
		tickCh = ticker.C
		defer ticker.Stop()
	}

	type job struct {
		target Target
		port   int
	}
	type result struct {
		target Target
		port   int
		open   bool
	}

	jobs := make(chan job)
	results := make(chan result, concurrency*2)

	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if tickCh != nil {
					select {
					case <-ctx.Done():
						return
					case <-tickCh:
					}
				}
				select {
				case <-ctx.Done():
					return
				default:
				}
				open, _ := s.scanPort(j.target.IP, j.port)
				select {
				case results <- result{target: j.target, port: j.port, open: open}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, t := range s.Targets {
			for _, p := range s.Ports {
				select {
				case <-ctx.Done():
					return
				case jobs <- job{target: t, port: p}:
				}
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	for r := range results {
		if !r.open {
			continue
		}
		event := schema.Event{
			"event_type": json.RawMessage(`"discover"`),
			"ip":         json.RawMessage(`"` + r.target.IP.String() + `"`),
			"port":       json.RawMessage(`"` + strconv.Itoa(r.port) + `"`),
			"protocol":   json.RawMessage(`"tcp"`),
		}
		if err := visitor(event); err != nil {
			// Drain remaining results to let workers finish without blocking.
			for range results {
			}
			return err
		}
	}

	return ctx.Err()
}

// scanRaw performs a raw SYN scan against each target/port pair, invoking
// visitor for each open port found. It requires CAP_NET_RAW / root.
func (s *Scanner) scanRaw(visitor func(event schema.Event) error) error {
	ctx := s.Context
	if ctx == nil {
		ctx = context.Background()
	}

	for _, target := range s.Targets {
		for _, port := range s.Ports {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			open, err := s.synAckScanRaw(target.IP, port)
			if err != nil {
				return err
			}
			if !open {
				continue
			}
			event := schema.Event{
				"event_type": json.RawMessage(`"discover"`),
				"ip":         json.RawMessage(`"` + target.IP.String() + `"`),
				"port":       json.RawMessage(`"` + strconv.Itoa(port) + `"`),
				"protocol":   json.RawMessage(`"tcp"`),
			}
			if err := visitor(event); err != nil {
				return err
			}
		}
	}
	return nil
}

// scanPort checks if a port is open on the target IP.
func (s *Scanner) scanPort(ip net.IP, port int) (bool, error) {
	return s.synAckScanConnect(ip, port)
}

// synAckScanConnect performs a TCP connect scan.
func (s *Scanner) synAckScanConnect(ip net.IP, port int) (bool, error) {
	address := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", address, s.Timeout)
	if err != nil {
		return false, nil
	}
	conn.Close()
	return true, nil
}

// synAckScanRaw performs a raw SYN scan using raw sockets (IPPROTO_TCP with
// IP_HDRINCL). It requires CAP_NET_RAW / root privileges.
func (s *Scanner) synAckScanRaw(ip net.IP, port int) (bool, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return false, fmt.Errorf("raw socket: %w (run with CAP_NET_RAW/root)", err)
	}
	defer syscall.Close(fd)

	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		return false, fmt.Errorf("IP_HDRINCL: %w", err)
	}

	ip4 := ip.To4()
	if ip4 == nil {
		return false, fmt.Errorf("raw scan requires IPv4 target, got %s", ip)
	}

	srcPort := uint16(32000 + (port % 8000))
	dstPort := uint16(port)

	// IP header (20 bytes)
	ipHeader := make([]byte, 20)
	ipHeader[0] = 0x45 // version 4, IHL 5
	binary.BigEndian.PutUint16(ipHeader[2:4], 20+20) // total length
	ipHeader[8] = 64                       // TTL
	ipHeader[9] = syscall.IPPROTO_TCP      // protocol TCP
	copy(ipHeader[12:16], ip4)             // source IP (kernel may rewrite)
	copy(ipHeader[16:20], ip4)             // dest IP = target

	// TCP header (20 bytes)
	tcpHeader := make([]byte, 20)
	binary.BigEndian.PutUint16(tcpHeader[0:2], srcPort)   // source port
	binary.BigEndian.PutUint16(tcpHeader[2:4], dstPort)   // dest port
	binary.BigEndian.PutUint32(tcpHeader[4:8], 0x12345678) // sequence
	binary.BigEndian.PutUint32(tcpHeader[8:12], 0)        // ack
	tcpHeader[12] = 0x50 // data offset 5
	tcpHeader[13] = tcpSyn // SYN flag
	binary.BigEndian.PutUint16(tcpHeader[14:16], 65535) // window

	packet := append(ipHeader, tcpHeader...)

	dest := &syscall.SockaddrInet4{
		Port: port,
		Addr: [4]byte(ip4),
	}

	if err := syscall.Sendto(fd, packet, 0, dest); err != nil {
		return false, fmt.Errorf("sendto: %w", err)
	}

	// Read the response on the raw socket with a deadline.
	result := make(chan bool, 1)
	errc := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				errc <- err
				return
			}
			if n < 40 {
				continue
			}
			// IP header length
			ihl := int(buf[0]&0x0f) * 4
			if n < ihl+20 {
				continue
			}
			// Response must come from our target IP
			srcIP := net.IP(buf[12:16])
			if !srcIP.Equal(ip) {
				continue
			}
			tcp := buf[ihl : ihl+20]
			dst := binary.BigEndian.Uint16(tcp[2:4])
			if dst != srcPort {
				continue
			}
			flags := tcp[13]
			if flags&tcpSynAck == tcpSynAck {
				result <- true
				return
			}
			if flags&tcpRst != 0 {
				result <- false
				return
			}
		}
	}()

	select {
	case open := <-result:
		return open, nil
	case err := <-errc:
		return false, err
	case <-time.After(3 * time.Second):
		return false, nil
	case <-s.Context.Done():
		return false, s.Context.Err()
	}
}

// DiscoverConfig holds configuration for the discover scanner.
type DiscoverConfig struct {
	Ports              []int
	RateLimit          int
	SourcePort         int
	Timeout            time.Duration
	DisableRecommended bool
	Blocklist          *NoScan
	MaxGoroutines      int
	Context            context.Context
	Targets            []Target
	UseRawSockets      bool
	Interface          string
}
