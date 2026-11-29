// Package discover provides target parsing, port parsing, and scanning capabilities.
package discover

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Target represents a scan target with IP and optional port.
type Target struct {
	IP   net.IP
	Mask net.IPMask
	Port string
}

// NoScan represents a blocklist of networks to exclude from scanning.
type NoScan struct {
	networks []*net.IPNet
}

// Networks returns the blocklisted networks.
func (n *NoScan) Networks() []*net.IPNet {
	return n.networks
}

// ParseTargets reads a targets file (CIDR, IP ranges, single IPs, - for stdin).
func ParseTargets(ctx context.Context, input string) ([]Target, error) {
	var targets []Target

	var reader io.Reader
	if input == "-" {
		reader = os.Stdin
	} else {
		f, err := os.Open(input)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		reader = f
	}

	scanner := bufio.NewReader(reader)
	for {
		line, err := scanner.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" {
			t, err := parseTarget(line)
			if err != nil {
				return nil, fmt.Errorf("invalid target %q: %w", line, err)
			}
			targets = append(targets, t)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}

	return targets, nil
}

// parseTarget parses a single target line (CIDR, IP range, or single IP).
func parseTarget(line string) (Target, error) {
	t := Target{}

	// Check for CIDR notation
	if strings.Contains(line, "/") {
		ip, ipNet, err := net.ParseCIDR(line)
		if err != nil {
			return t, err
		}
		t.IP = ip
		t.Mask = ipNet.Mask
		return t, nil
	}

	// Single IP
	ip := net.ParseIP(line)
	if ip == nil {
		return t, fmt.Errorf("invalid IP: %s", line)
	}
	t.IP = ip
	t.Mask = net.CIDRMask(32, 32)
	return t, nil
}

// ParsePortList parses a comma-separated list of ports or port ranges.
func ParsePortList(ports string) ([]int, error) {
	if ports == "" {
		return nil, nil
	}

	var result []int
	parts := strings.Split(ports, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.Contains(part, "-") {
			rangeParts := strings.SplitN(part, "-", 2)
			start, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range start: %s", rangeParts[0])
			}
			end, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range end: %s", rangeParts[1])
			}
			if start > end {
				return nil, fmt.Errorf("invalid port range: start > end (%d > %d)", start, end)
			}
			for p := start; p <= end; p++ {
				result = append(result, p)
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port: %s", part)
			}
			if p < 1 || p > 65535 {
				return nil, fmt.Errorf("port out of range: %d", p)
			}
			result = append(result, p)
		}
	}

	sort.Ints(result)
	return result, nil
}

// ipToUint32 converts a net.IP to uint32.
func ipToUint32(ip net.IP) uint32 {
	ip = ip.To4()
	if ip == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip)
}

// uint32ToIP converts a uint32 to net.IP.
func Uint32ToIP(n uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, n)
	return ip
}

// TargetRange represents a range of IP addresses.
type TargetRange struct {
	Start uint32
	End   uint32
}

// ExpandTargets expands CIDR ranges into individual target ranges.
func ExpandTargets(targets []Target) ([]TargetRange, error) {
	var ranges []TargetRange
	for _, t := range targets {
		start := ipToUint32(t.IP)
		var end uint32
		if t.Mask != nil {
			ones, bits := t.Mask.Size()
			if bits != 32 {
				continue // skip non-IPv4
			}
			// Handle /0 CIDR (entire IPv4 space) specially
			if ones == 0 {
				ranges = append(ranges, TargetRange{Start: 0, End: 0xFFFFFFFF})
				continue
			}
			count := 1 << (bits - ones)
			if count > 65536 {
				ranges = append(ranges, TargetRange{Start: start, End: start})
				continue
			}
			end = start + uint32(count) - 1
		} else {
			end = start
		}
		ranges = append(ranges, TargetRange{Start: start, End: end})
	}
	return ranges, nil
}

// LoadNoScan loads a noscan.conf blocklist file.
func LoadNoScan(path string) (*NoScan, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	ns := &NoScan{}
	scanner := bufio.NewReader(f)
	for {
		line, err := scanner.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			// Try CIDR notation first
			_, ipNet, err := net.ParseCIDR(line)
			if err == nil {
				ns.networks = append(ns.networks, ipNet)
				continue
			}
			// Try single IP
			singleIP := net.ParseIP(line)
			if singleIP != nil {
				_, singleIPNet, _ := net.ParseCIDR(singleIP.String() + "/32")
				ns.networks = append(ns.networks, singleIPNet)
				continue
			}
			// Try IP range notation (start-end)
			if strings.Contains(line, "-") {
				parts := strings.SplitN(line, "-", 2)
				startIP := net.ParseIP(strings.TrimSpace(parts[0]))
				endIP := net.ParseIP(strings.TrimSpace(parts[1]))
				if startIP == nil || endIP == nil {
					return nil, fmt.Errorf("invalid CIDR or IP range in noscan.conf: %s", line)
				}
				// Convert range to CIDR blocks (simplified: just use /32 for each IP in range)
				// For large ranges, this could be memory intensive
				start := ipToUint32(startIP)
				end := ipToUint32(endIP)
				if end < start {
					return nil, fmt.Errorf("invalid IP range: start > end (%s)", line)
				}
				// For ranges larger than /16, just add the start as /32 to avoid memory issues
				if end-start > 65536 {
					_, singleIPNet, _ := net.ParseCIDR(startIP.String() + "/32")
					ns.networks = append(ns.networks, singleIPNet)
					continue
				}
				for ip := start; ip <= end; ip++ {
					ipNet := net.IPNet{
						IP:   Uint32ToIP(ip),
						Mask: net.CIDRMask(32, 32),
					}
					ns.networks = append(ns.networks, &ipNet)
				}
				continue
			}
			return nil, fmt.Errorf("invalid CIDR or IP range in noscan.conf: %s", line)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}

	return ns, nil
}

// subtractRange subtracts blocklisted networks from a target range.
func subtractRange(r TargetRange, bl *NoScan) []TargetRange {
	ranges := []TargetRange{r}

	for _, net := range bl.Networks() {
		bStart := ipToUint32(net.IP)
		_, bits := net.Mask.Size()
		if bits != 32 {
			continue
		}
		bEnd := bStart

		var newRanges []TargetRange
		for _, cur := range ranges {
			if bEnd < cur.Start || bStart > cur.End {
				newRanges = append(newRanges, cur)
			} else {
				if cur.Start < bStart {
					newRanges = append(newRanges, TargetRange{Start: cur.Start, End: bStart - 1})
				}
				if cur.End > bEnd {
					newRanges = append(newRanges, TargetRange{Start: bEnd + 1, End: cur.End})
				}
			}
		}
		ranges = newRanges
	}

	return ranges
}

// FilterBlocklisted removes blocklisted targets from ranges.
func FilterBlocklisted(ranges []TargetRange, bl *NoScan) []TargetRange {
	if bl == nil {
		return ranges
	}
	var filtered []TargetRange
	for _, r := range ranges {
		filtered = append(filtered, subtractRange(r, bl)...)
	}
	return filtered
}
