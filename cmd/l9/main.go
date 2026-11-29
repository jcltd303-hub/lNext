package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"l9next/internal/codec"
	"l9next/internal/inventory"
	"l9next/internal/stream"
)

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: l9 <convert|normalize|domains|certificates|report|version> [flags]")
	}
	cmd := args[0]
	if cmd == "version" {
		_, e := fmt.Fprintln(stdout, "l9next 0.1.0")
		return e
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	f.SetOutput(stderr)
	input := f.String("input", "-", "input file or - for stdin")
	output := f.String("output", "-", "output file or - for stdout")
	unique := false
	from, to := "", ""
	switch cmd {
	case "domains":
		f.BoolVar(&unique, "unique", false, "sort and deduplicate")
	case "convert":
		f.StringVar(&from, "from", "hostport", "input format")
		f.StringVar(&to, "to", "l9", "output format")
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
	var process func(io.Reader, io.Writer) error
	switch cmd {
	case "normalize", "convert":
		if cmd == "normalize" {
			from, to = "l9", "l9"
		}
		var err error
		process, err = codec.Conversion(from, to)
		if err != nil {
			return err
		}
	case "domains":
		process = func(r io.Reader, w io.Writer) error {
			return inventory.Extract(r, w, unique)
		}
	case "certificates":
		process = inventory.Certificates
	case "report":
		process = inventory.Report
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
		return process(r, w)
	})
}
func main() {
	if e := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
