package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"netclair/internal/lnk"
)

func TestShortcut(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("droits d'administrateur nécessaires")
	}
	exe, err := program()
	if err != nil {
		t.Fatal(err)
	}
	desktop, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(desktop, "NetClair.lnk")
	if _, err := os.Stat(file); err == nil {
		t.Skip("ce bureau a déjà un raccourci NetClair")
	}
	defer os.Remove(file)
	dir := t.TempDir()
	if err := addShortcut(exe, dir); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := lnk.Parse(b); err != nil || !strings.EqualFold(filepath.Base(l.Target), filepath.Base(exe)) {
		t.Errorf("raccourci : %+v %v", l, err)
	}

	// Deleted by the user: it stays deleted, unless the program moved.
	os.Remove(file)
	if err := addShortcut(exe, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("le raccourci supprimé est revenu")
	}
	if err := addShortcut(exe+"x", dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("programme déplacé : %v", err)
	}
}
