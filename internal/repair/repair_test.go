package repair_test

import (
	"slices"
	"strings"
	"testing"

	"netclair/internal/fake"
	"netclair/internal/guard"
	"netclair/internal/repair"
	"netclair/internal/rules"
	"netclair/internal/scan"
	"netclair/internal/sysapi"
	"netclair/internal/winpath"
)

func summary(sys *sysapi.System) []string {
	var out []string
	for _, f := range scan.Run(sys, rules.Default()).Findings {
		out = append(out, f.Title+" | "+f.Detail)
	}
	slices.Sort(out)
	return out
}

// Repair everything, check that it is gone, undo everything, check that it is
// all back.
func TestRoundTrip(t *testing.T) {
	m, sys := fake.Demo()
	before := summary(sys)
	hosts, _ := sys.FS.ReadFile(sys.Env.HostsFile())
	e := &repair.Engine{Sys: sys}
	s, err := e.Repair(scan.Run(sys, rules.Default()).Findings)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range s.Records {
		if r.State != repair.Done || r.Error != "" {
			t.Errorf("%s : %s %s", r.Text, r.State, r.Error)
		}
	}
	if s.Records[0].Action.Kind != guard.ServiceDisable {
		t.Error("les services doivent passer en premier")
	}
	if m.Service("Orbiter").Running || m.Service("Orbiter").Start != sysapi.StartDisabled || !m.Service("Spooler").Running {
		t.Error("services : mauvais état")
	}
	if m.ProxyNotified != 1 {
		t.Error("Windows n'est pas prévenu du changement de proxy")
	}
	// Remaining: the report-only Chrome setting and the scheduled
	// task, which the fake disables without editing its file.
	for _, l := range summary(sys) {
		if !strings.HasPrefix(l, "Chrome : page d'accueil") && !strings.HasPrefix(l, "Tâche") {
			t.Errorf("reste après réparation : %s", l)
		}
	}
	if !m.DisabledTasks[`\openoffers`] {
		t.Error("tâche toujours active")
	}

	// The journal must be enough: use a new engine, as after a restart.
	s, err = (&repair.Engine{Sys: sys}).Restore(s.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range s.Records {
		if r.State != repair.Restored {
			t.Errorf("%s : %s", r.Text, r.State)
		}
	}
	if after := summary(sys); !slices.Equal(before, after) {
		t.Errorf("avant :\n%s\naprès :\n%s", strings.Join(before, "\n"), strings.Join(after, "\n"))
	}
	if m.Service("Orbiter").Start != sysapi.StartAuto || m.DisabledTasks[`\openoffers`] {
		t.Error("service ou tâche non restauré")
	}
	restored, _ := sys.FS.ReadFile(sys.Env.HostsFile())
	for _, l := range strings.Split(string(hosts), "\r\n") {
		if !strings.Contains(string(restored), l) {
			t.Errorf("ligne hosts perdue : %q", l)
		}
	}
}

func find(t *testing.T, sys *sysapi.System, title string) []scan.Finding {
	t.Helper()
	for _, f := range scan.Run(sys, rules.Default()).Findings {
		if strings.HasPrefix(f.Title, title) {
			return []scan.Finding{f}
		}
	}
	t.Fatalf("%s introuvable", title)
	return nil
}

func TestBrowserMustBeClosed(t *testing.T) {
	m, sys := fake.Demo()
	m.Processes["firefox.exe"] = true
	before := summary(sys)
	_, err := (&repair.Engine{Sys: sys}).Repair(scan.Run(sys, rules.Default()).Findings)
	if err == nil || !strings.Contains(err.Error(), "firefox.exe") {
		t.Fatalf("erreur : %v", err)
	}
	if !slices.Equal(before, summary(sys)) {
		t.Error("quelque chose a changé")
	}
}

func TestChangedSinceScan(t *testing.T) {
	_, sys := fake.Demo()
	f := find(t, sys, "Lancé au démarrage : Updater")
	k := f[0].Actions[0].Key
	if err := sys.Reg.SetValue(k, sysapi.StringValue("Updater", `C:\bon.exe`)); err != nil {
		t.Fatal(err)
	}
	s, err := (&repair.Engine{Sys: sys}).Repair(f)
	if err != nil {
		t.Fatal(err)
	}
	if s.Records[0].State != repair.Failed {
		t.Errorf("état %s", s.Records[0].State)
	}
	if v, err := sys.Reg.GetValue(k, "Updater"); err != nil || v.Text() != `C:\bon.exe` {
		t.Error("valeur supprimée alors qu'elle avait changé")
	}
}

func TestFailedMove(t *testing.T) {
	m, sys := fake.Demo()
	f := find(t, sys, "Dossier de")
	m.FailMove = true
	// The journal itself cannot be written: nothing may change.
	if _, err := (&repair.Engine{Sys: sys}).Repair(f); err == nil {
		t.Fatal("journal impossible à écrire, mais aucune erreur")
	}
	if _, err := sys.FS.Stat(f[0].Actions[0].Path); err != nil {
		t.Error("dossier déplacé sans journal")
	}
}

// A junction placed after the repair must not lead the restore elsewhere, not
// even to create a folder.
func TestRestoreThroughJunction(t *testing.T) {
	m, sys := fake.Demo()
	e := &repair.Engine{Sys: sys}
	f := find(t, sys, "Dossier de")
	s, err := e.Repair(f)
	if err != nil {
		t.Fatal(err)
	}
	parent := winpath.Dir(f[0].Actions[0].Path)
	m.Links[parent] = `C:\Windows`
	if s, err = e.Restore(s.ID, nil); err == nil || s.Records[0].State != repair.Done {
		t.Errorf("restauration à travers une jonction : %v", err)
	}
	delete(m.Links, parent)
	if _, err := e.Restore(s.ID, nil); err != nil {
		t.Error(err)
	}
}

func TestRestoreDoesNotOverwrite(t *testing.T) {
	m, sys := fake.Demo()
	e := &repair.Engine{Sys: sys}
	s, err := e.Repair(find(t, sys, "Dossier de"))
	if err != nil {
		t.Fatal(err)
	}
	m.AddFile(`C:\Program Files (x86)\ORBTR\nouveau.txt`, "x")
	if _, err := e.Restore(s.ID, nil); err == nil {
		t.Error("un dossier existant a été écrasé")
	}
	if _, err := e.Restore(`..\..\Windows`, nil); err == nil {
		t.Error("identifiant de session non vérifié")
	}
}

// A download on another drive is renamed in place, and comes back.
func TestBlockDownload(t *testing.T) {
	m, sys := fake.New()
	sys.Env.Downloads = `D:\Downloads`
	const path = `D:\Downloads\a.exe`
	m.AddFile(path, "x")
	f := []scan.Finding{{Title: "a", Actions: []guard.Action{{Kind: guard.Block, Path: path}}}}
	e := &repair.Engine{Sys: sys}
	s, err := e.Repair(f)
	if err != nil || s.Records[0].State != repair.Done {
		t.Fatalf("réparation : %v %+v", err, s)
	}
	list, _ := sys.FS.ReadDir(sys.Env.Downloads)
	if len(list) != 1 || list[0].Name != "a.exe."+s.ID+".quarantaine" {
		t.Fatalf("dossier : %+v", list)
	}
	// Downloaded again in the meantime: nothing is overwritten.
	m.AddFile(path, "nouveau")
	if _, err := e.Restore(s.ID, nil); err == nil {
		t.Error("le nouveau fichier est écrasé")
	}
	again, err := e.Repair(f)
	if err != nil || again.Records[0].State != repair.Done {
		t.Fatalf("seconde réparation : %v %+v", err, again)
	}
	if _, err := e.Restore(s.ID, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := sys.FS.ReadFile(path); string(b) != "x" {
		t.Errorf("contenu : %q", b)
	}
}
