package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"l9next/internal/codec"
	"l9next/internal/inventory"
	"l9next/internal/stream"
)

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runContext(context.Background(), args, stdin, stdout, stderr)
}

func runContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: l9 <convert|normalize|domains|certificates|report|version|transform> [flags]")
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
	switch cmd {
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
	case "normalize", "certificates", "report":
	default:
		return fmt.Errorf("unknown command %q", cmd)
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
	var process func(io.Reader, io.Writer) error
	switch cmd {
	case "normalize", "convert", "transform":
		if cmd == "normalize" {
			from, to = "l9", "l9"
		}
		var err error
		process, err = codec.Conversion(from, to, opts)
		if err != nil {
			return err
		}
	case "domains":
		process = func(r io.Reader, w io.Writer) error {
			return inventory.Extract(r, w, opts, unique)
		}
	case "certificates":
		process = func(r io.Reader, w io.Writer) error { return inventory.Certificates(r, w, opts) }
	case "report":
		process = func(r io.Reader, w io.Writer) error { return inventory.Report(r, w, opts) }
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
	return stream.Output(*output, stdout, func(w io.Writer) error {
		if err := process(r, w); err != nil {
			return err
		}
		return ctx.Err()
	})
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if e := runContext(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
