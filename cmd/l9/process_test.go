package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCLIProcessHelper(t *testing.T) {
	if os.Getenv("L9NEXT_TEST_PROCESS") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{"l9"}, os.Args[i+1:]...)
			main()
			os.Exit(0)
		}
	}
	os.Exit(2)
}

func TestCLIProcessContract(t *testing.T) {
	for _, tc := range []struct {
		name, mode, input, output, diagnostics string
		status                                 int
	}{
		{"success", "normalize", "{\"port\":443}\n", "{\"port\":443}\n", "", 0},
		{"malformed", "normalize", "null\n", "", "line 1: expected object\n", 1},
		{"unsupported", "missing-command", "", "", "unknown command \"missing-command\"\n", 1},
		{"version", "version", "", "l9next 0.1.0\n", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			cmd := exec.Command(os.Args[0], "-test.run=^TestCLIProcessHelper$", "--", tc.mode)
			for _, entry := range os.Environ() {
				if !strings.HasPrefix(entry, "L9NEXT_") && !strings.HasPrefix(entry, "GORACE=") {
					cmd.Env = append(cmd.Env, entry)
				}
			}
			cmd.Env = append(cmd.Env, "L9NEXT_TEST_PROCESS=1", "GORACE=atexit_sleep_ms=0")
			cmd.Stdin = strings.NewReader(tc.input)
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			status := 0
			if err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
				status = exit.ExitCode()
			}
			if status != tc.status || stdout.String() != tc.output || stderr.String() != tc.diagnostics {
				t.Fatalf("status %d, stdout %q, stderr %q", status, &stdout, &stderr)
			}
		})
	}
}
