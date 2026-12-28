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
//
// NetClair runs elevated, often from a folder that any program of the user can
// write to. The new file is therefore held from the check of its content until
// release is called, so that nothing can take its place before it is started.
// exe must come from Locate.
func Replace(exe string, content []byte, test func(path string) error) (release func(), err error) {
	next, old := sibling(exe, "new"), sibling(exe, "old")
	if err := os.Remove(next); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := create(next, content); err != nil {
		return nil, err
	}
	defer os.Remove(next) // already renamed on success
	f, err := hold(next, content)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			f.close()
		}
	}()
	if err := test(next); err != nil {
		return nil, fmt.Errorf("la nouvelle version ne démarre pas : %w", err)
	}
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.Rename(exe, old); err != nil {
		return nil, err
	}
	if err := f.rename(exe); err != nil {
		return nil, errors.Join(err, os.Rename(old, exe))
	}
	return f.close, nil
}

// create writes a new file. It never follows or reuses an existing one.
func create(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	return errors.Join(err, f.Close())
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
