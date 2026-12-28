package winsys

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"netclair/internal/rules"
	"netclair/internal/scan"
	"netclair/internal/sysapi"
	"netclair/internal/winpath"
)

// These tests run on a real Windows machine. They only write to a temporary
// folder and to HKCU\Software\NetClairTest.

func TestRegistry(t *testing.T) {
	r := reg{}
	for _, view := range []int{64, 32} {
		k := sysapi.Key{Path: `HKCU\Software\NetClairTest`, View: view}
		sub := k.Sub("Sous-clé")
		t.Cleanup(func() { r.DeleteKey(sub); r.DeleteKey(k) })
		want := sysapi.StringValue("Nom", "été")
		if err := r.SetValue(sub, want); err != nil {
			t.Fatal(err)
		}
		if err := r.SetValue(sub, sysapi.Value{Name: "", Type: 3}); err != nil {
			t.Fatal(err)
		}
		if v, err := r.GetValue(sub, "Nom"); err != nil || v.Text() != "été" || v.Type != sysapi.RegSZ {
			t.Errorf("lu : %+v %v", v, err)
		}
		if vals, err := r.Values(sub); err != nil || len(vals) != 2 {
			t.Errorf("valeurs : %v %v", vals, err)
		}
		if subs, err := r.SubKeys(k); err != nil || len(subs) != 1 || subs[0] != "Sous-clé" {
			t.Errorf("sous-clés : %v %v", subs, err)
		}
		if err := r.DeleteValue(sub, "Nom"); err != nil {
			t.Error(err)
		}
		if _, err := r.GetValue(sub, "Nom"); !errors.Is(err, sysapi.ErrNotExist) {
			t.Errorf("valeur supprimée : %v", err)
		}
		if err := errors.Join(r.DeleteKey(sub), r.DeleteKey(k)); err != nil {
			t.Error(err)
		}
		if _, err := r.Values(k); !errors.Is(err, sysapi.ErrNotExist) {
			t.Errorf("clé supprimée : %v", err)
		}
	}
}

func TestFiles(t *testing.T) {
	f := files{}
	dir, err := f.RealPath(t.TempDir()) // the runner's TEMP can be a short name
	if err != nil {
		t.Fatal(err)
	}
	p := winpath.Join(dir, "a.txt")
	if err := f.WriteFile(p, []byte("un")); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, 0o444)
	if err := f.WriteFile(p, []byte("2")); err != nil {
		t.Errorf("fichier en lecture seule : %v", err)
	}
	if b, _ := f.ReadFile(p); string(b) != "2" {
		t.Errorf("lu : %q", b)
	}
	os.Chmod(p, 0o666)
	if _, err := f.Stat(p + "x"); !errors.Is(err, sysapi.ErrNotExist) {
		t.Errorf("fichier absent : %v", err)
	}

	target, link := winpath.Join(dir, "cible"), winpath.Join(dir, "lien")
	os.Mkdir(target, 0o755)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink : %v %s", err, out)
	}
	if real, err := f.RealPath(link); err != nil || !winpath.Equal(real, target) {
		t.Errorf("jonction : %q %v", real, err)
	}
	if e, err := f.Stat(link); err != nil || e.Dir {
		t.Errorf("une jonction ne doit pas être suivie : %+v %v", e, err)
	}
	if err := f.Move(target, winpath.Join(dir, "deplace")); err != nil {
		t.Error(err)
	}
}

func TestSecureDir(t *testing.T) {
	p := filepath.Join(t.TempDir(), "NetClair")
	if err := SecureDir(p); err != nil {
		t.Skipf("droits d'administrateur nécessaires : %v", err)
	}
	if err := SecureDir(p); err != nil {
		t.Errorf("deuxième lancement : %v", err)
	}
	if err := os.WriteFile(filepath.Join(p, "x"), nil, 0o600); err != nil {
		t.Error(err)
	}
	other := filepath.Join(t.TempDir(), "NetClair")
	if err := os.Mkdir(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SecureDir(other); err == nil {
		t.Error("dossier aux permissions ordinaires accepté")
	}
}

func TestExecutable(t *testing.T) {
	t.Setenv("SystemRoot", `C:\Windows`)
	for cmd, want := range map[string]string{
		`"C:\Program Files\A B\a.exe" -k x`:       `C:\Program Files\A B\a.exe`,
		`C:\Program Files\A B\a.exe -k x`:         `C:\Program Files\A B\a.exe`,
		`C:\a.exe`:                                `C:\a.exe`,
		`\SystemRoot\System32\svchost.exe -k net`: `C:\Windows\System32\svchost.exe`,
		`system32\x.exe`:                          `C:\Windows\system32\x.exe`,
		`\??\C:\b.exe`:                            `C:\b.exe`,
	} {
		if got := executable(cmd); got != want {
			t.Errorf("%q : %q, attendu %q", cmd, got, want)
		}
	}
}

// A scan of the real machine must work and find ordinary services.
func TestScanThisMachine(t *testing.T) {
	sys, err := New()
	if err != nil {
		t.Fatal(err)
	}
	list, err := sys.Services.List()
	if err != nil || len(list) < 20 {
		t.Errorf("%d services : %v", len(list), err)
	}
	if len(sys.Running(filepath.Base(os.Args[0]))) != 1 {
		t.Error("ce programme n'est pas vu comme actif")
	}
	rep := scan.Run(sys, rules.Default())
	t.Log(rep.Text())
	for _, f := range rep.Findings {
		if f.Level == scan.Detected {
			t.Errorf("faux positif : %s : %s", f.Title, f.Detail)
		}
	}
}
