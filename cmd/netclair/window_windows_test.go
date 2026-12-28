package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == windowCommand {
		if err := runWindow(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func browserDirs() []string {
	dirs, _ := filepath.Glob(filepath.Join(os.Getenv("ProgramData"), "NetClair-WebView2-*"))
	return dirs
}

// The real window, without administrator rights, shows a page that knows the
// secret. Nothing of the secret or of the folder stays on the disk.
func TestWindow(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("droits d'administrateur nécessaires")
	}
	const secret = "SecretDeLaFenetre"
	shown := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/shown" {
			shown <- r.Header.Get("X-Secret")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<script>fetch("/shown", {headers: {"X-Secret": window.netclairToken}})</script>`))
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- showWindow(ctx, srv.URL, secret) }()
	select {
	case got := <-shown:
		if got != secret {
			t.Errorf("secret reçu par la page : %q", got)
		}
	case err := <-done:
		t.Fatalf("la fenêtre s'est fermée : %v", err)
	case <-time.After(time.Minute):
		t.Fatal("la fenêtre ne s'ouvre pas")
	}

	dirs := browserDirs()
	if len(dirs) != 1 {
		t.Fatalf("dossiers du navigateur : %v", dirs)
	}
	time.Sleep(12 * time.Second) // the browser writes its history a little later
	if !holds(dirs[0], "127.0.0.1") {
		t.Error("adresse introuvable : la recherche du secret ne prouve rien")
	}
	if holds(dirs[0], secret) {
		t.Error("le secret est écrit sur le disque")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("la fenêtre ne se ferme pas")
	}
	if dirs := browserDirs(); len(dirs) > 0 {
		t.Errorf("dossier non supprimé : %v", dirs)
	}
}

// holds reports whether a file of dir has this text, in UTF-8 or UTF-16.
func holds(dir, text string) (found bool) {
	var wide []byte
	for _, c := range []byte(text) {
		wide = append(wide, c, 0)
	}
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			found = found || bytes.Contains(b, []byte(text)) || bytes.Contains(b, wide)
		}
		return nil
	})
	return found
}
