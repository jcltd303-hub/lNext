// Package main implements the l9next CLI scan command.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"crypto/rand"
	"net"
	"sort"
	"strings"
	"time"

	"l9next/internal/discover"
	"l9next/internal/explore"
	"l9next/internal/identify"
	"l9next/internal/store"
	"l9next/internal/schema"
	"l9next/internal/stream"
)

// runScan executes the continuous scan pipeline described in pip.txt:
//
//	1. Take targets.txt and subtract noscan.conf to generate master target list
//	2. Select a random target that hasn't been scanned on this scan version
//	3. Scan it using raw, jarm, plugins, top 100 ports, enumerating services and secrets
//	4. Save results including discovered services and secrets to sqlite idempotent with scan version
//	5. Repeat until all targets are scanned
//	6. Increment scan version
//	7. Go to step 2
func runScan(
	ctx context.Context,
	stderr io.Writer,
	targetsFile, blacklistFile, dbPath string,
	scanVersion int64,
	ports string,
	rateLimit, maxGoroutines, maxResults int,
	discoverRate, discoverSourcePort int,
	discoverDisableRecommended bool,
	discoverMaxGoroutines int,
	identifyMaxThreads int,
	identifyDeepHTTP bool,
	identifyHTTPPath string,
	identifyTimeout time.Duration,
	identifyActiveJARM bool,
	exploreMaxThreads int,
	exploreTimeout time.Duration,
	exploreDisableExplore, exploreDisableHTTPPlugins, exploreExfiltrate bool,
	exploreOption string,
	exploreDebug bool,
	explorePluginPaths string,
	raw bool,
) error {

	// Step 1: Generate master target list from targets.txt minus noscan.conf
	targets, err := discover.ParseTargets(context.Background(), targetsFile)
	if err != nil {
		return fmt.Errorf("failed to parse targets: %w", err)
	}

	var blocklist *discover.NoScan
	if blacklistFile != "" {
		blocklist, err = discover.LoadNoScan(blacklistFile)
		if err != nil {
			return fmt.Errorf("failed to load blocklist: %w", err)
		}
	}

	ranges, err := discover.ExpandTargets(targets)
	if err != nil {
		return fmt.Errorf("failed to expand targets: %w", err)
	}
	ranges = discover.FilterBlocklisted(ranges, blocklist)

	// Guard: if the blocklist removed every target, the scan has nothing to do.
	// Without this guard the loop would spin forever incrementing the version.
	scannable := uint64(0)
	for _, r := range ranges {
		scannable += uint64(r.End) - uint64(r.Start) + 1
	}
	if scannable == 0 {
		return fmt.Errorf("no scannable targets remain after applying blocklist %q to %q", blacklistFile, targetsFile)
	}

	// Sort ranges by start IP
	sort.Slice(ranges, func(i, j int) bool {
		return ranges[i].Start < ranges[j].Start
	})

	// Open SQLite database for scan state
	db, err := store.OpenWritable(dbPath)
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	// Ensure scan schema exists
	if err := store.EnsureScanSchema(ctx, db); err != nil {
		return fmt.Errorf("failed to ensure scan schema: %w", err)
	}

	// Determine scan version
	sv, err := store.GetOrCreateScanVersion(ctx, db, scanVersion)
	if err != nil {
		return fmt.Errorf("failed to determine scan version: %w", err)
	}
	fmt.Fprintf(stderr, "scan version: %d\n", sv)

	// Get already-scanned IPs for this version
	scanned, err := store.GetScannedIPs(ctx, db, sv)
	if err != nil {
		return fmt.Errorf("failed to get scanned IPs: %w", err)
	}
	scannedSet := make(map[string]bool)
	for _, ip := range scanned {
		scannedSet[ip] = true
	}
	fmt.Fprintf(stderr, "already scanned this version: %d\n", len(scannedSet))

	// Parse ports
	portList, err := discover.ParsePortList(ports)
	if err != nil {
		return fmt.Errorf("invalid ports: %w", err)
	}
	if len(portList) == 0 {
		return fmt.Errorf("at least one port must be specified")
	}

	// Raw SYN scanning is not implemented in this build; fail fast instead of
	// silently degrading to a connect scan.
	if raw {
		return discover.ErrRawUnsupported
	}

	// Main scan loop
	for {
		// Select a random unscanned target
		targetIP, err := pickRandomUnscanned(ranges, scannedSet)
		if err == errAllScanned {
			fmt.Fprintf(stderr, "all targets scanned for version %d, incrementing version\n", sv)
			sv++
			if err := store.SetScanVersion(ctx, db, sv); err != nil {
				return fmt.Errorf("failed to increment scan version: %w", err)
			}
			scanned = nil
			scannedSet = make(map[string]bool)
			continue
		}
		if err != nil {
			return err
		}

		fmt.Fprintf(stderr, "scanning %s\n", targetIP)

		// Run discover -> identify -> explore pipeline for this target
		events, err := scanTarget(ctx, stderr, targetIP, portList, rateLimit, maxGoroutines, maxResults,
			discoverRate, discoverSourcePort, discoverDisableRecommended, discoverMaxGoroutines,
			identifyMaxThreads, identifyDeepHTTP, identifyHTTPPath, identifyTimeout, identifyActiveJARM,
			exploreMaxThreads, exploreTimeout, exploreDisableExplore, exploreDisableHTTPPlugins,
			exploreExfiltrate, exploreOption, exploreDebug, explorePluginPaths)
		if err != nil {
			fmt.Fprintf(stderr, "scan failed for %s: %v\n", targetIP, err)
			// Mark as scanned even on failure to avoid infinite retry
			if err := store.MarkScanned(ctx, db, sv, targetIP); err != nil {
				return fmt.Errorf("failed to mark scanned: %w", err)
			}
			scannedSet[targetIP] = true
			continue
		}

		// Store results in SQLite
		if err := store.ImportScan(ctx, db, sv, targetIP, events); err != nil {
			return fmt.Errorf("failed to store scan results: %w", err)
		}

		// Mark as scanned
		if err := store.MarkScanned(ctx, db, sv, targetIP); err != nil {
			return fmt.Errorf("failed to mark scanned: %w", err)
		}
		scannedSet[targetIP] = true
	}
}

// errAllScanned is returned when all targets have been scanned for the current version.
var errAllScanned = fmt.Errorf("all targets scanned")

// pickRandomUnscanned selects a random target IP that hasn't been scanned yet.
func pickRandomUnscanned(ranges []discover.TargetRange, scanned map[string]bool) (string, error) {
	// Calculate total number of available IPs using 64-bit arithmetic to avoid
	// uint32 overflow on full-space ranges.
	var total uint64
	for _, r := range ranges {
		total += uint64(r.End) - uint64(r.Start) + 1
	}

	if total == 0 {
		return "", errAllScanned
	}

	// Try up to 1000 times to find an unscanned IP
	for attempt := 0; attempt < 1000; attempt++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(total)))
		if err != nil {
			return "", err
		}
		offset := uint64(n.Int64())

		for _, r := range ranges {
			rangeSize := uint64(r.End) - uint64(r.Start) + 1
			if offset < rangeSize {
				ip := discover.Uint32ToIP(r.Start + uint32(offset))
				ipStr := ip.String()
				if !scanned[ipStr] {
					return ipStr, nil
				}
				break
			}
			offset -= rangeSize
		}
	}

	return "", errAllScanned
}

// scanTarget runs the discover -> identify -> explore pipeline for a single target.
func scanTarget(
	ctx context.Context,
	stderr io.Writer,
	targetIP string,
	ports []int,
	rateLimit, maxGoroutines, maxResults int,
	discoverRate, discoverSourcePort int,
	discoverDisableRecommended bool,
	discoverMaxGoroutines int,
	identifyMaxThreads int,
	identifyDeepHTTP bool,
	identifyHTTPPath string,
	identifyTimeout time.Duration,
	identifyActiveJARM bool,
	exploreMaxThreads int,
	exploreTimeout time.Duration,
	exploreDisableExplore, exploreDisableHTTPPlugins, exploreExfiltrate bool,
	exploreOption string,
	exploreDebug bool,
	explorePluginPaths string,
) ([]schema.Event, error) {

	var events []schema.Event

	// Step 1: Discover - run SYN scan on the single target
	ip := net.ParseIP(targetIP)
	if ip == nil {
		return nil, fmt.Errorf("invalid target IP: %s", targetIP)
	}

	dconfig := discover.DiscoverConfig{
		Ports:               ports,
		RateLimit:           rateLimit,
		SourcePort:          discoverSourcePort,
		Timeout:             5 * time.Second,
		DisableRecommended:  discoverDisableRecommended,
		Blocklist:           nil,
		MaxGoroutines:       maxGoroutines,
		Context:             ctx,
		Targets:             []discover.Target{{IP: ip, Mask: net.CIDRMask(32, 32)}},
		UseRawSockets: false,
		Interface:     "",
	}

	disc := discover.NewScanner(dconfig)
	var discoverEvents []schema.Event

	err := disc.Scan(func(event schema.Event) error {
		discoverEvents = append(discoverEvents, event)
		events = append(events, event)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("discover scan failed: %w", err)
	}

	// Step 2: Identify - identify each discovered open port
	if len(discoverEvents) == 0 {
		return events, nil
	}

	var identifyEvents []schema.Event
	for _, ev := range discoverEvents {
		ipStr := ev.String("ip")
		portStr := ev.String("port")
		if ipStr == "" || portStr == "" {
			continue
		}

		idconfig := identify.IdentifyConfig{
			MaxThreads:  identifyMaxThreads,
			DeepHTTP:    identifyDeepHTTP,
			HTTPPath:    identifyHTTPPath,
			Timeout:     identifyTimeout,
			Context:     ctx,
			ActiveJARM:  identifyActiveJARM,
		}
		ident := identify.NewIdentifier(idconfig)

		jobs := []identify.IdentifyJob{
			{IP: ipStr, Port: portStr},
		}

		err := ident.Identify(jobs, func(event schema.Event) error {
			events = append(events, event)
			identifyEvents = append(identifyEvents, event)
			return nil
		})
		if err != nil {
			fmt.Fprintf(stderr, "identify failed for %s:%s: %v\n", ipStr, portStr, err)
		}
	}

	// Step 3: Explore - explore each identified service
	if len(identifyEvents) == 0 {
		return events, nil
	}

	// Collect identify output as JSON lines for explore input
	var identifyBuf strings.Builder
	for _, ev := range identifyEvents {
		data, _ := json.Marshal(ev)
		identifyBuf.Write(data)
		identifyBuf.WriteByte('\n')
	}

	plugins := explore.GetBuiltinPlugins()
	if explorePluginPaths != "" {
		// External plugin loading would go here
	}

	econfig := explore.ExploreConfig{
		MaxThreads:         exploreMaxThreads,
		ExploreTimeout:     int(exploreTimeout.Seconds()),
		DisableExplore:     exploreDisableExplore,
		DisableHTTPPlugins: exploreDisableHTTPPlugins,
		Exfiltrate:         exploreExfiltrate,
		Option:             exploreOption,
		Debug:              exploreDebug,
		Context:            ctx,
	}

	var exploreBuf strings.Builder
	err = explore.StreamExplore(strings.NewReader(identifyBuf.String()), &exploreBuf, stream.Options{Context: ctx}, econfig, plugins)
	if err != nil {
		fmt.Fprintf(stderr, "explore failed for %s: %v\n", ip, err)
	} else {
		// Parse explore output and add to events
		decoder := json.NewDecoder(strings.NewReader(exploreBuf.String()))
		for decoder.More() {
			var ev schema.Event
			if err := decoder.Decode(&ev); err == nil {
				events = append(events, ev)
			}
		}
	}

	if maxResults > 0 && len(events) > maxResults {
		events = events[:maxResults]
	}

	return events, nil
}
