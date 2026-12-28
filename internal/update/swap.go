package update

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func sibling(exe, tag string) string {
	ext := filepath.Ext(exe)
	return strings.TrimSuffix(exe, ext) + "." + tag + ext
}

// Replace installs a new program in place of exe. Windows does not let a
// running program be overwritten, but does let it be renamed. The new program
// must pass the test first; on any error the old one stays in place.
func Replace(exe string, content []byte, test func(path string) error) error {
	next, old := sibling(exe, "new"), sibling(exe, "old")
	defer os.Remove(next) // already renamed on success
	if err := os.WriteFile(next, content, 0o755); err != nil {
		return err
	}
	if err := test(next); err != nil {
		return fmt.Errorf("la nouvelle version ne démarre pas : %w", err)
	}
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(exe, old); err != nil {
		return err
	}
	if err := os.Rename(next, exe); err != nil {
		return errors.Join(err, os.Rename(old, exe))
	}
	return nil
}

// Rollback puts back the program replaced by Replace.
func Rollback(exe string) error {
	old := sibling(exe, "old")
	if _, err := os.Stat(old); err != nil {
		return err
	}
	broken := sibling(exe, "new")
	if err := os.Rename(exe, broken); err != nil {
		return err
	}
	if err := os.Rename(old, exe); err != nil {
		return errors.Join(err, os.Rename(broken, exe))
	}
	os.Remove(broken)
	return nil
}

// Cleanup removes the previous program after an update. The old process may
// still be closing, so it tries for a few seconds.
func Cleanup(exe string) {
	for range 20 {
		if err := os.Remove(sibling(exe, "old")); err == nil || errors.Is(err, os.ErrNotExist) {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// ReportsVersion returns a test that runs "program version" and compares the
// answer.
func ReportsVersion(want string) func(string) error {
	return func(path string) error {
		out, err := exec.Command(path, "version").Output()
		if err != nil {
			return err
		}
		if got := strings.TrimSpace(string(out)); got != want {
			return fmt.Errorf("version %q au lieu de %q", got, want)
		}
		return nil
	}
}
