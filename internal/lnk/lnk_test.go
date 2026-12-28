package lnk

import (
	"bytes"
	"testing"
)

const chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`

func TestRewriteArguments(t *testing.T) {
	b := Build(chrome, `--profile-directory="Défaut" http://bad.example/`)
	l, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if l.Target != chrome || l.Arguments != `--profile-directory="Défaut" http://bad.example/` {
		t.Fatalf("lu : %q %q", l.Target, l.Arguments)
	}
	for _, args := range []string{`--profile-directory="Défaut"`, ""} {
		out, err := l.WithArguments(args)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out, Build(chrome, args)) {
			t.Errorf("args %q : le reste du fichier a changé", args)
		}
	}
}

// A damaged shortcut must give an error, never a panic.
func TestTruncated(t *testing.T) {
	b := Build(chrome, "http://bad.example/")
	for n := range len(b) - 4 {
		if _, err := Parse(b[:n]); err == nil {
			t.Errorf("fichier coupé à %d octets accepté", n)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(Build(chrome, "http://bad.example/"))
	f.Add(Build(chrome, ""))
	f.Fuzz(func(t *testing.T, b []byte) {
		if l, err := Parse(b); err == nil && l.Arguments != "" {
			if out, err := l.WithArguments(""); err != nil {
				t.Fatal(err)
			} else if _, err := Parse(out); err != nil {
				t.Fatal(err)
			}
		}
	})
}
