package winsys

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"netclair/internal/repair"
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
	inside := winpath.Join(target, "b.txt")
	if err := f.WriteFile(inside, []byte("intact")); err != nil {
		t.Fatal(err)
	}

	// Edit, including a read-only file and an abandoned change.
	os.Chmod(p, 0o444)
	if err := f.Edit(p, func(old []byte) ([]byte, error) { return append(old, "+long"...), nil }); err != nil {
		t.Error(err)
	}
	if i, err := os.Stat(p); err != nil || i.Mode()&0o200 != 0 {
		t.Error("l'attribut lecture seule est perdu")
	}
	if err := f.Edit(p, func([]byte) ([]byte, error) { return []byte("x"), nil }); err != nil {
		t.Error(err)
	}
	if err := f.Edit(p, func([]byte) ([]byte, error) { return nil, errors.New("abandon") }); err == nil {
		t.Error("erreur perdue")
	}
	if b, _ := f.ReadFile(p); string(b) != "x" {
		t.Errorf("après modification : %q", b)
	}
	os.Chmod(p, 0o666)

	hard := winpath.Join(dir, "dur.txt")
	if err := os.Link(inside, hard); err != nil {
		t.Fatal(err)
	}
	if err := f.Edit(hard, func([]byte) ([]byte, error) { return []byte("pirate"), nil }); err == nil {
		t.Error("fichier modifié à travers un lien physique")
	}
	os.Remove(hard)

	// Nothing may be changed through a junction.
	through := winpath.Join(link, "b.txt")
	if err := f.Edit(through, func([]byte) ([]byte, error) { return []byte("pirate"), nil }); err == nil {
		t.Error("fichier modifié à travers une jonction")
	}
	if err := f.Move(through, winpath.Join(dir, "vole")); err == nil {
		t.Error("fichier pris à travers une jonction")
	}
	if err := f.Move(p, winpath.Join(link, "a.txt")); err == nil {
		t.Error("fichier déposé à travers une jonction")
	}
	if err := f.MkdirAll(winpath.Join(link, `x\y`)); err == nil {
		t.Error("dossier créé à travers une jonction")
	}
	if list, _ := f.ReadDir(target); len(list) != 1 {
		t.Errorf("la cible de la jonction a changé : %v", list)
	}
	if b, _ := f.ReadFile(inside); string(b) != "intact" {
		t.Errorf("contenu : %q", b)
	}

	// "app." is another folder than "app": a junction to it must be seen.
	dotted := `\\?\` + dir + `\app.`
	if err := os.Mkdir(dotted, 0o755); err != nil {
		t.Fatal(err)
	}
	app := winpath.Join(dir, "app")
	junction(t, app, dir+`\app.`)
	if real, err := f.RealPath(app); err != nil || winpath.Same(real, app) {
		t.Errorf("jonction vers « app. » non vue : %q %v", real, err)
	}
	if err := f.MkdirAll(winpath.Join(app, "x")); err == nil {
		t.Error("dossier créé à travers une jonction vers « app. »")
	}
	os.Remove(app)
	os.Remove(dotted)

	// Ordinary moves: a folder, a file over another, the junction itself.
	deep := winpath.Join(dir, `n1\n2`)
	if err := errors.Join(f.MkdirAll(deep), f.MkdirAll(deep)); err != nil {
		t.Fatal(err)
	}
	if err := f.Move(link, winpath.Join(deep, "lien")); err != nil {
		t.Errorf("jonction : %v", err)
	}
	if _, err := f.Stat(inside); err != nil {
		t.Errorf("la cible a suivi la jonction : %v", err)
	}
	if err := f.Move(target, winpath.Join(deep, "deplace")); err != nil {
		t.Error(err)
	}
	if err := f.Move(p, winpath.Join(deep, `deplace\b.txt`)); err != nil {
		t.Errorf("remplacement : %v", err)
	}
	if b, _ := f.ReadFile(winpath.Join(deep, `deplace\b.txt`)); string(b) != "x" {
		t.Errorf("après remplacement : %q", b)
	}
	if err := f.Move(p, winpath.Join(dir, "z")); !errors.Is(err, sysapi.ErrNotExist) {
		t.Errorf("source absente : %v", err)
	}
	if real, err := f.RealPath("C:"); err != nil || real != "C:" {
		t.Errorf("racine : %q %v", real, err)
	}
}

// junction creates a junction to the exact target. mklink would drop the
// trailing dot of a name.
func junction(t *testing.T, link, target string) {
	t.Helper()
	if err := os.Mkdir(link, 0o755); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(link)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	path := utf16.Encode([]rune(`\??\` + target))
	size := uint16(2 * len(path))
	le := binary.LittleEndian
	b := le.AppendUint32(nil, windows.IO_REPARSE_TAG_MOUNT_POINT)
	// Data length, reserved, then offset and length of the target and of the
	// empty display name.
	for _, v := range []uint16{8 + size + 4, 0, 0, size, size + 2, 0} {
		b = le.AppendUint16(b, v)
	}
	for _, v := range append(path, 0, 0) {
		b = le.AppendUint16(b, v)
	}
	var n uint32
	if err := windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &b[0], uint32(len(b)), nil, 0, &n, nil); err != nil {
		t.Fatal(err)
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

func TestDefender(t *testing.T) {
	ask := defender(os.Getenv("ProgramFiles"))
	scan := func(p string) (string, error) { return ask(p, false) }
	dir := filepath.Join(t.TempDir(), "été")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	clean, bad := filepath.Join(dir, "sain.exe"), filepath.Join(dir, "essai.com")
	os.WriteFile(clean, []byte("sain"), 0o644)
	// The harmless EICAR test file, put together here so that this source and
	// the test program are not detected themselves.
	eicar := strings.NewReplacer("1", "EICAR", "2", "ANTIVIRUS").Replace(`X5O!P%@AP[4\PZX54(P^)7CC)7}$1-STANDARD-2-TEST-FILE!$H+H*`)
	if err := os.WriteFile(bad, []byte(eicar), 0o644); err != nil {
		t.Skipf("fichier de test bloqué : %v", err)
	}
	if threat, err := scan(clean); err != nil {
		t.Skipf("Defender indisponible : %v", err)
	} else if threat != "" {
		t.Errorf("faux positif : %s", threat)
	}
	threat, err := scan(bad)
	if err != nil || !strings.Contains(threat, "EICAR") {
		t.Errorf("EICAR : %q %v", threat, err)
	}
	t.Logf("EICAR : %s", threat)
	if _, err := os.Stat(bad); err != nil {
		t.Errorf("Defender a touché au fichier : %v", err)
	}
	if _, err := scan(bad + "x"); !errors.Is(err, sysapi.ErrNotExist) {
		t.Errorf("fichier absent : %v", err)
	}
	for _, name := range []string{strings.Repeat("a", 300) + ".exe", strings.Repeat("a ", 9000), "a\tb.exe", strings.Repeat(`a\`, 20000) + "b.exe"} {
		if _, err := scan(filepath.Join(dir, name)); !errors.Is(err, sysapi.ErrNotExist) {
			t.Errorf("nom impossible %.20q : %.200v", name, err)
		}
	}
	for out, want := range map[string]string{
		"Threat                  : PUA:Win32/InstallCore\r\n": "PUA:Win32/InstallCore",
		"    file                : D:\\x\\a.exe\r\n":          "",
		"CmdTool: Failed with hr = 0x80070002.\r\n":           "",
	} {
		got := ""
		if m := threatName.FindStringSubmatch(out); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q : %q", out, got)
		}
	}
}

// The real program, as New builds it, must report a bad download.
func TestScanAsksDefender(t *testing.T) {
	sys, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if sys.Antivirus == nil {
		t.Fatal("Defender n'est pas branché")
	}
	if sys.Env.Downloads == "" {
		t.Error("dossier Téléchargements introuvable")
	}
	dir, err := sys.FS.RealPath(t.TempDir()) // without short names
	if err != nil {
		t.Fatal(err)
	}
	sys.Env.Downloads = dir
	// Only what this test writes, not the whole machine.
	sys.Env.LocalAppData, sys.Env.AppData, sys.Env.LocalLow = "", "", ""
	if sys.Env.ProgramData, err = sys.FS.RealPath(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	sys.Env.Temp = sys.Env.ProgramData
	p := filepath.Join(sys.Env.Downloads, "essai.exe")
	eicar := strings.NewReplacer("1", "EICAR", "2", "ANTIVIRUS").Replace(`X5O!P%@AP[4\PZX54(P^)7CC)7}$1-STANDARD-2-TEST-FILE!$H+H*`)
	if err := os.WriteFile(p, []byte(eicar), 0o644); err != nil {
		t.Skipf("fichier de test bloqué : %v", err)
	}
	if _, err := sys.Antivirus(p, true); err != nil {
		t.Skipf("Defender indisponible : %v", err)
	}
	odd := filepath.Join(sys.Env.ProgramData, "Microsoft Update", "é", "%TEMP%.exe")
	os.MkdirAll(filepath.Dir(odd), 0o755)
	if err := os.WriteFile(odd, []byte(eicar), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := scan.Run(sys, rules.Default())
	if !strings.Contains(rep.Text(), odd) {
		t.Errorf("%s non signalé : %s", odd, rep.Text())
	}
	for _, f := range rep.Findings {
		if f.Title == "Fichier signalé : essai.exe" && strings.Contains(f.Advice, "EICAR") {
			e := &repair.Engine{Sys: sys}
			s, err := e.Repair([]scan.Finding{f})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(p); s.Records[0].State != repair.Done || !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("neutralisation : %s %v", s.Text(), err)
			}
			if _, err := e.Restore(s.ID, nil); err != nil {
				t.Error(err)
			}
			if _, err := os.Stat(p); err != nil {
				t.Error(err)
			}
			return
		}
	}
	t.Errorf("téléchargement non signalé : %s", rep.Text())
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

// A full repair of the real registry, on the test machines only: it uses the
// real quarantine. The keys name programs that do not exist.
func TestRepairRegistry(t *testing.T) {
	if os.Getenv("CI") == "" {
		t.Skip("seulement sur les machines de test")
	}
	sys, err := New()
	if err != nil {
		t.Fatal(err)
	}
	sys.Antivirus = nil // not useful here
	const nt = `\SOFTWARE\Microsoft\Windows NT\CurrentVersion\`
	const program = `C:\netclair-essai\absent.exe`
	diverted := sysapi.Key{Path: "HKLM" + nt + `Image File Execution Options\netclair-essai.exe`, View: 64}
	old := sysapi.Key{Path: "HKCU" + nt + "Windows", View: 64}
	hidden := sysapi.Key{Path: `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`, View: 64}
	adware := sysapi.Key{Path: `HKCU\SOFTWARE\InstallCore`, View: 64}
	if _, err := sys.Reg.Values(adware); err == nil {
		t.Fatal("cette machine a déjà la clé d'essai")
	}
	values := []struct {
		k sysapi.Key
		v sysapi.Value
	}{
		{diverted, sysapi.StringValue("Debugger", program)},
		{old, sysapi.StringValue("Load", program)},
		{hidden, sysapi.StringValue("NetClairEssai", program)},
		{adware.Sub("Uninstall"), sysapi.StringValue("add_desc", program)},
	}
	for _, v := range values {
		if err := sys.Reg.SetValue(v.k, v.v); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		sys.Reg.DeleteKey(diverted)
		sys.Reg.DeleteValue(old, "Load")
		sys.Reg.DeleteValue(hidden, "NetClairEssai")
		sys.Reg.DeleteKey(adware.Sub("Uninstall"))
		sys.Reg.DeleteKey(adware)
	}()
	ours := func() (out []scan.Finding) {
		for _, f := range scan.Run(sys, rules.Default()).Findings {
			if strings.Contains(f.Detail, program) || strings.Contains(f.Detail, "InstallCore") {
				out = append(out, f)
			}
		}
		return out
	}
	found := ours()
	if len(found) != len(values) {
		t.Fatalf("%d résultats au lieu de %d : %+v", len(found), len(values), found)
	}
	e := &repair.Engine{Sys: sys}
	s, err := e.Repair(found)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(winpath.Join(sys.Env.DataDir(), "Quarantine", s.ID))
	for _, r := range s.Records {
		if r.State != repair.Done {
			t.Errorf("%s : %s %s", r.Text, r.State, r.Error)
		}
	}
	if left := ours(); len(left) != 0 {
		t.Errorf("reste après réparation : %+v", left)
	}
	if _, err := e.Restore(s.ID, nil); err != nil {
		t.Fatal(err)
	}
	for _, v := range values {
		if got, err := sys.Reg.GetValue(v.k, v.v.Name); err != nil || got.Text() != program {
			t.Errorf("%s [%s] non restauré : %q %v", v.k, v.v.Name, got.Text(), err)
		}
	}
}

func TestReadDir(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "dossier"), 0o755)
	os.WriteFile(filepath.Join(dir, "fichier"), nil, 0o644)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(dir, "jonction"), dir).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	list, err := files{}.ReadDir(dir)
	if err != nil || len(list) != 3 {
		t.Fatalf("%v %+v", err, list)
	}
	for _, e := range list {
		if e.Dir != (e.Name == "dossier") || e.Link != (e.Name == "jonction") || time.Since(e.Time).Abs() > time.Hour {
			t.Errorf("%+v", e)
		}
	}
}
