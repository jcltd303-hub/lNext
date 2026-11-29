package main

import (
	"flag"
	"fmt"
	"io"
	"l9next/internal/inventory"
	"os"
	"path/filepath"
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
	if cmd == "convert" && (to != "l9" || (from != "hostport" && from != "l9")) {
		return fmt.Errorf("unsupported conversion")
	}
	if *input != "-" && *input == *output {
		return fmt.Errorf("input and output must differ")
	}
	r := stdin
	w := stdout
	if *input != "-" {
		h, e := os.Open(*input)
		if e != nil {
			return e
		}
		defer h.Close()
		r = h
	}
	var temp *os.File
	if *output != "-" {
		var e error
		temp, e = os.CreateTemp(filepath.Dir(*output), ".l9-output-*")
		if e != nil {
			return e
		}
		defer os.Remove(temp.Name())
		defer temp.Close()
		w = temp
	}
	var err error
	switch cmd {
	case "convert":
		if from == "hostport" {
			err = inventory.Hostports(r, w)
		} else {
			err = inventory.Normalize(r, w)
		}
	case "normalize":
		err = inventory.Normalize(r, w)
	case "domains":
		err = inventory.Extract(r, w, unique)
	case "certificates":
		err = inventory.Certificates(r, w)
	case "report":
		err = inventory.Report(r, w)
	}
	if err != nil {
		return err
	}
	if temp != nil {
		if err = temp.Close(); err != nil {
			return err
		}
		return os.Rename(temp.Name(), *output)
	}
	return nil
}
func main() {
	if e := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
