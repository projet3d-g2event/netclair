//go:build !windows

package update

import (
	"os"
	"path/filepath"
)

// Locate returns the path of a file without any link.
func Locate(path string) (string, error) { return filepath.EvalSymlinks(path) }

// Away from Windows the update only runs for development, without elevation.
type held struct{ path string }

func hold(path string, _ []byte) (*held, error) { return &held{path}, nil }

func (f *held) rename(to string) error { return os.Rename(f.path, to) }

func (f *held) close() {}
