package stream

import (
	"io"
	"os"
	"path/filepath"
)

// Output writes to stdout or stages a file and replaces the destination after success.
func Output(path string, stdout io.Writer, write func(io.Writer) error) error {
	if path == "-" {
		return write(stdout)
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".l9-output-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if err := write(temp); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}
