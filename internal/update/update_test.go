package update

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"netclair/internal/rules"
)

const newRules = `{"schema":1,"version":50,"date":"2027-01-01","families":[{"name":"X","verified":true,"sources":["test"],"domains":["bad.example"]}]}`

type server struct {
	files map[string][]byte
	key   *mldsa.PrivateKey
	c     *Client
}

func setup(t *testing.T) *server {
	t.Helper()
	key, err := mldsa.GenerateKey(Algorithm())
	if err != nil {
		t.Fatal(err)
	}
	s := &server{files: map[string][]byte{}, key: key}
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := s.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(h.Close)
	s.c = &Client{URL: h.URL + "/latest.json", PublicKey: key.PublicKey(), AppVersion: "1.0.0", Platform: "windows-amd64", Dir: t.TempDir()}
	s.publish(t, 50, "1.1.0")
	return s
}

func (s *server) publish(t *testing.T, rulesVersion int, app string) {
	t.Helper()
	s.files["/rules.json"] = []byte(newRules)
	s.files["/app.exe"] = []byte("nouveau programme")
	var m Manifest
	m.Rules.Version, m.Rules.File = rulesVersion, Describe("rules.json", s.files["/rules.json"])
	m.App.Version = app
	m.App.Builds = map[string]File{"windows-amd64": Describe("app.exe", s.files["/app.exe"])}
	b, err := Sign(s.key, m)
	if err != nil {
		t.Fatal(err)
	}
	s.files["/latest.json"] = b
}

func TestUpdate(t *testing.T) {
	s, ctx := setup(t), context.Background()
	m, raw, err := s.c.Fetch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	set, err := s.c.UpdateRules(ctx, m, raw, 1)
	if err != nil || set == nil || set.Version != 50 {
		t.Fatalf("règles : %v %v", set, err)
	}
	if set, err := s.c.Rules(); err != nil || set.Version != 50 {
		t.Errorf("règles non conservées : %v %v", set, err)
	}
	if b, err := s.c.DownloadApp(ctx, m); err != nil || string(b) != "nouveau programme" {
		t.Errorf("programme : %q %v", b, err)
	}

	// Same or older versions are left alone.
	if set, err := s.c.UpdateRules(ctx, m, raw, 50); set != nil || err != nil {
		t.Errorf("règles réinstallées : %v %v", set, err)
	}
	s.c.AppVersion = "1.10.0"
	if b, err := s.c.DownloadApp(ctx, m); b != nil || err != nil {
		t.Errorf("retour en arrière : %q %v", b, err)
	}
}

func TestAttacks(t *testing.T) {
	ctx := context.Background()
	t.Run("autre clé", func(t *testing.T) {
		s := setup(t)
		s.key, _ = mldsa.GenerateKey(Algorithm())
		s.publish(t, 50, "1.1.0")
		if _, _, err := s.c.Fetch(ctx); err == nil {
			t.Error("manifeste accepté")
		}
	})
	t.Run("manifeste modifié", func(t *testing.T) {
		s := setup(t)
		s.files["/latest.json"] = bytes.Replace(s.files["/latest.json"], []byte(`"payload":"ey`), []byte(`"payload":"eY`), 1)
		if _, _, err := s.c.Fetch(ctx); err == nil {
			t.Error("manifeste accepté")
		}
	})
	t.Run("fichiers modifiés", func(t *testing.T) {
		s := setup(t)
		m, raw, err := s.c.Fetch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		s.files["/rules.json"] = []byte(strings.Replace(newRules, "bad.example", "bon.example", 1))
		s.files["/app.exe"] = []byte("nouveau programmE")
		if set, err := s.c.UpdateRules(ctx, m, raw, 1); err == nil || set != nil {
			t.Error("règles acceptées")
		}
		if _, err := s.c.DownloadApp(ctx, m); err == nil {
			t.Error("programme accepté")
		}
		if _, err := os.Stat(s.c.cacheFile()); err == nil {
			t.Error("règles refusées mais conservées")
		}
	})
	t.Run("cache modifié", func(t *testing.T) {
		s := setup(t)
		m, raw, _ := s.c.Fetch(ctx)
		if _, err := s.c.UpdateRules(ctx, m, raw, 1); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(s.c.cacheFile(), []byte(`{"manifest":"e30=","rules":"e30="}`), 0o600)
		set, err := s.c.Rules()
		if err == nil || set.Version != rules.Default().Version {
			t.Errorf("cache accepté : %v %v", set, err)
		}
	})
	t.Run("http", func(t *testing.T) {
		s := setup(t)
		s.c.URL = "http://updates.example.com/latest.json"
		if _, _, err := s.c.Fetch(ctx); err == nil || !strings.Contains(err.Error(), "non sécurisée") {
			t.Errorf("erreur : %v", err)
		}
	})
	t.Run("hors ligne", func(t *testing.T) {
		s := setup(t)
		s.c.URL = "http://127.0.0.1:1/latest.json"
		if _, _, err := s.c.Fetch(ctx); err == nil {
			t.Error("aucune erreur")
		}
		if set, err := s.c.Rules(); err != nil || set == nil {
			t.Errorf("règles intégrées indisponibles : %v", err)
		}
	})
}

func TestReplace(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "NetClair.exe")
	read := func() string { b, _ := os.ReadFile(exe); return string(b) }
	os.WriteFile(exe, []byte("v1"), 0o755)
	exe, err := Locate(exe)
	if err != nil {
		t.Fatal(err)
	}
	ok := func(string) error { return nil }

	if _, err := Replace(exe, []byte("cassé"), func(string) error { return errors.New("plantage") }); err == nil || read() != "v1" {
		t.Errorf("version cassée installée : %v %q", err, read())
	}
	// While held, the new program cannot be swapped for another one.
	tamper := func(path string) {
		if runtime.GOOS != "windows" {
			return
		}
		if os.WriteFile(path, []byte("pirate"), 0o755) == nil || os.Rename(path, path+".x") == nil || os.Remove(path) == nil {
			t.Errorf("%s remplaçable pendant la mise à jour", path)
		}
	}
	release, err := Replace(exe, []byte("v2"), func(path string) error { tamper(path); return nil })
	if err != nil {
		t.Fatal(err)
	}
	tamper(exe)
	release()
	if read() != "v2" {
		t.Fatalf("remplacement : %q", read())
	}
	if err := Rollback(exe); err != nil || read() != "v1" {
		t.Errorf("retour arrière : %v %q", err, read())
	}
	if release, err = Replace(exe, []byte("v3"), ok); err != nil {
		t.Fatal(err)
	}
	release()
	Cleanup(exe)
	if files, _ := os.ReadDir(filepath.Dir(exe)); len(files) != 1 || read() != "v3" {
		t.Errorf("fichiers restants : %v", files)
	}
}

// The program folder must not be reached through a junction: it could be
// pointed at another program between the check and the start.
func TestReplaceThroughJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("jonctions Windows")
	}
	dir := t.TempDir()
	target, link := filepath.Join(dir, "cible"), filepath.Join(dir, "lien")
	os.Mkdir(target, 0o755)
	os.WriteFile(filepath.Join(target, "NetClair.exe"), []byte("v1"), 0o755)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink : %v %s", err, out)
	}
	tested := false
	_, err := Replace(filepath.Join(link, "NetClair.exe"), []byte("v2"), func(string) error { tested = true; return nil })
	if err == nil || tested {
		t.Errorf("mise à jour à travers une jonction : %v, programme lancé : %v", err, tested)
	}
	if list, _ := os.ReadDir(target); len(list) != 1 {
		t.Errorf("fichiers restants : %v", list)
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"1.0.1", "1.0.0", true}, {"1.10.0", "1.9.9", true}, {"1.0.0", "1.0.0", false}, {"0.9.9", "1.0.0", false}} {
		if got, err := Newer(c.a, c.b); err != nil || got != c.want {
			t.Errorf("%s > %s : %v %v", c.a, c.b, got, err)
		}
	}
	if _, err := Newer("dev", "1.0.0"); err == nil {
		t.Error("version invalide acceptée")
	}
}
