//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"netclair/internal/sysapi"
)

// Away from Windows only the demo and the update work, for development.

func realSystem() (*sysapi.System, error) {
	return nil, errors.New("NetClair analyse uniquement Windows. Essayez : netclair demo")
}

func dataDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "NetClair")
	return dir, os.MkdirAll(dir, 0o700)
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "Erreur :", msg)
	os.Exit(1)
}

var confirmWindow func(string) bool // the page asks

func addShortcut(string, string) error { return nil }

func runShortcut() error { return errors.New("commande réservée à Windows") }

func runWindow() error { return errors.New("commande réservée à Windows") }

func showWindow(_ context.Context, addr, token string) error {
	fmt.Println("Interface :", addr+"/#"+token)
	select {}
}
