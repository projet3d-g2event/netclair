package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"crypto/mldsa"

	"netclair/internal/update"
)

// TestSelfUpdate builds two versions of the program and lets the old one
// replace itself with the new one while it runs.
func TestSelfUpdate(t *testing.T) {
	if runtime.GOOS == "windows" && os.Getenv("CI") == "" {
		t.Skip("écrit dans C:\\ProgramData\\NetClair : réservé à la CI")
	}
	home := t.TempDir() // the cache folder, away from Windows
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)

	files := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(files[r.URL.Path]) }))
	defer srv.Close()
	key, err := mldsa.GenerateKey(update.Algorithm())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	build := func(name, v string) string {
		out := filepath.Join(dir, name+".exe")
		flags := "-X main.version=" + v + " -X main.updateURL=" + srv.URL + "/latest.json -X main.publicKey=" +
			base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
		if b, err := exec.Command("go", "build", "-ldflags", flags, "-o", out, ".").CombinedOutput(); err != nil {
			t.Fatalf("compilation : %v %s", err, b)
		}
		return out
	}
	run := func(exe string, args ...string) string {
		b, err := exec.Command(exe, args...).CombinedOutput()
		if err != nil {
			t.Errorf("%v : %v %s", args, err, b)
		}
		return strings.TrimSpace(string(b))
	}
	exe := build("NetClair", "1.0.0")
	files["/app.exe"], _ = os.ReadFile(build("v2", "1.1.0"))
	files["/rules.json"] = []byte(`{"schema":1,"version":1000,"date":"2027-01-01","families":[]}`)
	publish := func(v string) {
		var m update.Manifest
		m.Rules.Version, m.Rules.File = 1000, update.Describe("rules.json", files["/rules.json"])
		m.App.Version = v
		m.App.Builds = map[string]update.File{runtime.GOOS + "-" + runtime.GOARCH: update.Describe("app.exe", files["/app.exe"])}
		if files["/latest.json"], err = update.Sign(key, m); err != nil {
			t.Fatal(err)
		}
	}

	// A program that does not report the announced version is refused.
	publish("9.9.9")
	if b, err := exec.Command(exe, "update").CombinedOutput(); err == nil || run(exe, "version") != "1.0.0" {
		t.Errorf("mauvaise version installée : %s", b)
	}
	publish("1.1.0")
	if out := run(exe, "update"); !strings.Contains(out, "installée") {
		t.Errorf("mise à jour : %s", out)
	}
	if v := run(exe, "version"); v != "1.1.0" {
		t.Errorf("version après mise à jour : %s", v)
	}
	if out := run(exe, "update"); out != "À jour." {
		t.Errorf("deuxième mise à jour : %s", out)
	}
	if runtime.GOOS == "windows" { // update, then scan with the new version
		exe = build("Autre", "1.0.0")
		if out := run(exe, "scan"); !strings.Contains(out, "Analyse NetClair") || run(exe, "version") != "1.1.0" {
			t.Errorf("analyse après mise à jour : %s", out)
		}
	}
}
