package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"l9next/internal/codec"
	"l9next/internal/enrich"
	"l9next/internal/inventory"
	"l9next/internal/store"
	"l9next/internal/stream"
)

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runContext(context.Background(), args, stdin, stdout, stderr)
}

func runContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: l9 <convert|normalize|domains|certificates|report|scan|version|transform|enrich|import|export|compare|prune|backup|restore> [flags]")
	}
	cmd := args[0]
	if cmd == "version" {
		_, e := fmt.Fprintln(stdout, "l9next 0.1.0")
		return e
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	f.SetOutput(stderr)
	configPath := f.String("config", "", "path to JSON configuration")
	input := f.String("input", "-", "input file or - for stdin")
	output := f.String("output", "-", "output file or - for stdout")
	limit := f.Int("max-record-bytes", 0, "record buffer limit (0 uses codec default)")
	malformed := f.String("malformed", "error", "malformed input policy: error or skip")
	unique := false
	from, to := "", ""
	var database string
	var reportFormat string
	var schemaProfile string
	var runID, beforeRun, afterRun int64
var cutoff, backupFile, pluginName string
var scanTargets string
var scanBlacklist string
var scanDB string
var scanVersion int64
var scanPorts string
var scanRateLimit int
var scanMaxGoroutines int
var scanMaxResults int
var discoverRaw bool
var discoverRate int
var discoverSourcePort int
var discoverDisableRecommended bool
var discoverMaxGoroutines int
var identifyMaxThreads int
var identifyDeepHTTP bool
var identifyHTTPPath string
var identifyTimeout time.Duration
var identifyActiveJARM bool
var exploreMaxThreads int
var exploreTimeout time.Duration
var exploreDisableExplore bool
var exploreDisableHTTPPlugins bool
var exploreExfiltrate bool
var exploreOption string
var exploreDebug bool
var explorePluginPaths string
switch cmd {
	case "enrich":
		f.StringVar(&pluginName, "plugin", "certificate-domains", "offline enrichment plugin")
	case "domains":
		f.BoolVar(&unique, "unique", false, "sort and deduplicate")
	case "convert", "transform":
		f.StringVar(&from, "from", "hostport", "input format")
		f.StringVar(&to, "to", "l9", "output format")
		if cmd == "transform" {
			for _, name := range []string{"input-format", "i"} {
				f.StringVar(&from, name, "hostport", "input format")
			}
			for _, name := range []string{"output-format", "o"} {
				f.StringVar(&to, name, "l9", "output format")
			}
			for _, name := range []string{"source-file", "s"} {
				f.StringVar(input, name, "-", "input file or - for stdin")
			}
			for _, name := range []string{"target-file", "f"} {
				f.StringVar(output, name, "-", "output file or - for stdout")
			}
		}
	case "normalize":
		f.StringVar(&schemaProfile, "schema", "raw", "normalization schema: raw or l9-go")
	case "report":
		f.StringVar(&reportFormat, "format", "json", "report format: json, csv, or html")
	case "certificates":
		f.StringVar(&from, "from", "l9", "certificate source: l9 or pem")
	case "import", "export", "compare", "prune", "backup", "restore":
		f.StringVar(&database, "db", "", "SQLite inventory file (required)")
		switch cmd {
		case "export":
			f.Int64Var(&runID, "run", 0, "export a single run (0 exports unique observations)")
		case "compare":
			f.Int64Var(&beforeRun, "before", 0, "earlier run ID")
			f.Int64Var(&afterRun, "after", 0, "later run ID")
		case "prune":
			f.StringVar(&cutoff, "before", "", "remove runs older than this RFC3339 time")
		case "backup", "restore":
			f.StringVar(&backupFile, "backup", "", "SQLite snapshot path")
		}
	case "scan":
		f.StringVar(&scanTargets, "targets", "targets.txt", "target input file (CIDR, IP ranges, single IPs)")
		f.StringVar(&scanBlacklist, "blacklist-file", "noscan.conf", "path to noscan.conf blocklist file")
		f.StringVar(&scanDB, "db", "l9scan.db", "SQLite inventory file for scan results")
		f.Int64Var(&scanVersion, "scan-version", 0, "scan version (0 = auto-increment)")
		f.StringVar(&scanPorts, "ports", "80,443,8080,8443,22,21,25,53,110,143,993,995,3306,3389,5432,6379,27017,9200", "comma-separated list of ports or port ranges to scan")
		f.IntVar(&scanRateLimit, "rate-limit", 0, "maximum packets per second (0 = unlimited)")
		f.IntVar(&scanMaxGoroutines, "max-goroutines", 0, "maximum concurrent workers (0 = auto)")
		f.IntVar(&scanMaxResults, "max-results", 0, "maximum results per target (0 = unlimited)")
		f.BoolVar(&discoverRaw, "raw", false, "use raw SYN/ACK scan (requires root/CAP_NET_RAW, build with 'raw' tag)")
		f.IntVar(&discoverRate, "discover-rate", 0, "discover rate limit packets per second")
		f.IntVar(&discoverSourcePort, "source-port", 0, "source port for SYN packets")
		f.BoolVar(&discoverDisableRecommended, "disable-recommended", false, "disable recommended blocklist")
		f.IntVar(&discoverMaxGoroutines, "discover-max-goroutines", 0, "discover concurrent workers")
		f.IntVar(&identifyMaxThreads, "identify-max-threads", 10, "identify concurrent threads")
		f.BoolVar(&identifyDeepHTTP, "deep-http", false, "enable deep HTTP inspection")
		f.StringVar(&identifyHTTPPath, "http-path", "/", "HTTP path for inspection")
		f.DurationVar(&identifyTimeout, "identify-timeout", 5*time.Second, "identify timeout")
		f.BoolVar(&identifyActiveJARM, "active-jarm", false, "enable active JARM scanning")
		f.IntVar(&exploreMaxThreads, "explore-max-threads", 10, "explore concurrent threads")
		f.DurationVar(&exploreTimeout, "explore-timeout", 30*time.Second, "exploration timeout")
		f.BoolVar(&exploreDisableExplore, "disable-explore", false, "disable exploration stage")
		f.BoolVar(&exploreDisableHTTPPlugins, "disable-http-plugins", false, "disable HTTP plugins")
		f.BoolVar(&exploreExfiltrate, "exfiltrate", false, "enable exfiltration stage")
		f.StringVar(&exploreOption, "option", "", "explore option string")
		f.BoolVar(&exploreDebug, "debug", false, "debug output")
		f.StringVar(&explorePluginPaths, "plugins", "", "comma-separated plugin paths")
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
	metrics := new(bool)
	switch cmd {
	case "convert", "transform", "normalize", "domains", "certificates", "report", "enrich", "import":
		metrics = f.Bool("metrics", false, "write a JSON processing summary to stderr")
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	if err := applyConfig(f, *configPath, os.LookupEnv); err != nil {
		return err
	}
	if *limit < 0 || *limit > 16<<20 {
		return fmt.Errorf("max-record-bytes must be between 0 and 16777216")
	}
	opts := stream.Options{Context: ctx, Limit: *limit}
	if *metrics {
		if cmd == "certificates" && from == "pem" {
			return fmt.Errorf("metrics require line-based input")
		}
		opts.Counters = new(stream.Counters)
	}
	switch *malformed {
	case "error":
	case "skip":
		opts.OnMalformed = func(err error) error {
			_, writeErr := fmt.Fprintln(stderr, err)
			return writeErr
		}
	default:
		return fmt.Errorf("unknown malformed input policy %q", *malformed)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if cmd == "scan" {
		database = scanDB
	}
	if f.Lookup("db") != nil {
		if database == "" || database == "-" {
			return fmt.Errorf("a SQLite file is required via --db")
		}
		if sameFile(database, *input) || sameFile(database, *output) {
			return fmt.Errorf("database must differ from input and output")
		}
	}
	if cmd == "backup" || cmd == "restore" {
		if backupFile == "" || backupFile == "-" || sameFile(database, backupFile) {
			return fmt.Errorf("a distinct SQLite snapshot file is required via --backup")
		}
		if *input != "-" || *output != "-" {
			return fmt.Errorf("backup and restore use the --db and --backup paths")
		}
		if cmd == "restore" {
			return store.Snapshot(ctx, backupFile, database)
		}
		return store.Snapshot(ctx, database, backupFile)
	}
	if f.Lookup("db") != nil && cmd != "import" && cmd != "scan" && *input != "-" {
		return fmt.Errorf("%s uses no input file", cmd)
	}
	var process func(io.Reader, io.Writer) error
	switch cmd {
	case "normalize":
		switch schemaProfile {
		case "raw":
			from, to = "l9", "l9"
		case "l9-go":
			process = func(r io.Reader, w io.Writer) error { return codec.NormalizeGo(r, w, opts) }
		default:
			return fmt.Errorf("unknown schema profile %q", schemaProfile)
		}
	case "convert", "transform":
	case "enrich":
		plugin, err := enrich.Lookup(pluginName)
		if err != nil {
			return err
		}
		process = func(r io.Reader, w io.Writer) error { return enrich.Run(r, w, opts, plugin) }
	case "domains":
		process = func(r io.Reader, w io.Writer) error {
			return inventory.Extract(r, w, opts, unique)
		}
	case "import":
		process = func(r io.Reader, w io.Writer) error {
			result, err := store.Import(ctx, database, r, opts)
			if err != nil {
				return err
			}
			return json.NewEncoder(w).Encode(result)
		}
	case "export":
		if runID < 0 {
			return fmt.Errorf("export requires a nonnegative run ID")
		}
		process = func(_ io.Reader, w io.Writer) error { return store.Export(ctx, database, runID, w) }
	case "compare":
		if beforeRun <= 0 || afterRun <= 0 {
			return fmt.Errorf("compare requires positive --before and --after run IDs")
		}
		process = func(_ io.Reader, w io.Writer) error {
			result, err := store.Compare(ctx, database, beforeRun, afterRun)
			if err != nil {
				return err
			}
			return json.NewEncoder(w).Encode(result)
		}
	case "prune":
		at, err := time.Parse(time.RFC3339, cutoff)
		if err != nil {
			return fmt.Errorf("prune requires --before in RFC3339 format")
		}
		process = func(_ io.Reader, w io.Writer) error {
			result, err := store.Prune(ctx, database, at)
			if err != nil {
				return err
			}
			return json.NewEncoder(w).Encode(result)
		}
	case "certificates":
		switch from {
		case "l9":
			process = func(r io.Reader, w io.Writer) error { return inventory.Certificates(r, w, opts) }
		case "pem":
			process = func(r io.Reader, w io.Writer) error { return inventory.PEMCertificates(r, w, opts) }
		default:
			return fmt.Errorf("unknown certificate source %q", from)
		}
	case "report":
		process = func(r io.Reader, w io.Writer) error { return inventory.Report(r, w, opts, reportFormat) }
	case "scan":
		process = func(rio io.Reader, wio io.Writer) error {
			return runScan(ctx, stderr, scanTargets, scanBlacklist, scanDB, scanVersion, scanPorts, scanRateLimit, scanMaxGoroutines, scanMaxResults, discoverRate, discoverSourcePort, discoverDisableRecommended, discoverMaxGoroutines, identifyMaxThreads, identifyDeepHTTP, identifyHTTPPath, identifyTimeout, identifyActiveJARM, exploreMaxThreads, exploreTimeout, exploreDisableExplore, exploreDisableHTTPPlugins, exploreExfiltrate, exploreOption, exploreDebug, explorePluginPaths, discoverRaw)
		}
	}
	if process == nil {
		var err error
		process, err = codec.Conversion(from, to, opts)
		if err != nil {
			return err
		}
	}
	if *input != "-" && *input == *output {
		return fmt.Errorf("input and output must differ")
	}
	r := stdin
	if *input != "-" {
		h, e := os.Open(*input)
		if e != nil {
			return e
		}
		defer h.Close()
		r = h
	}
	start := time.Now()
	err := stream.Output(*output, stdout, func(w io.Writer) error {
		if err := process(r, w); err != nil {
			return err
		}
		return ctx.Err()
	})
	if opts.Counters != nil {
		summary := struct {
			Command   string `json:"command"`
			Status    string `json:"status"`
			ElapsedMS int64  `json:"elapsed_ms"`
			stream.Counters
		}{cmd, "ok", time.Since(start).Milliseconds(), *opts.Counters}
		if err != nil {
			summary.Status = "failed"
		}
		err = errors.Join(err, json.NewEncoder(stderr).Encode(summary))
	}
	return err
}
func sameFile(a, b string) bool {
	if a == "-" || b == "-" {
		return false
	}
	leftPath, leftPathErr := filepath.Abs(a)
	rightPath, rightPathErr := filepath.Abs(b)
	if leftPathErr == nil && rightPathErr == nil && leftPath == rightPath {
		return true
	}
	left, leftErr := os.Stat(a)
	right, rightErr := os.Stat(b)
	return leftErr == nil && rightErr == nil && os.SameFile(left, right)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if e := runContext(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
