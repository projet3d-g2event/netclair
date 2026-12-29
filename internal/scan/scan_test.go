package scan_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"netclair/internal/fake"
	"netclair/internal/repair"
	"netclair/internal/rules"
	"netclair/internal/scan"
	"netclair/internal/sysapi"
	"netclair/internal/winpath"
)

func TestDemoMachine(t *testing.T) {
	_, sys := fake.Demo()
	rep := scan.Run(sys, rules.Default())
	if len(rep.Errors) > 0 {
		t.Errorf("erreurs : %v", rep.Errors)
	}
	want := map[string]scan.Level{
		"Dossier de Search Protect (ORBTR)":                                 scan.Detected,
		"Clé de Search Protect (ORBTR)":                                     scan.Detected,
		"Service Orbiter":                                                   scan.Detected,
		"Lancé au démarrage : Home":                                         scan.Detected,
		"Lancé au démarrage : Updater":                                      scan.Check,
		"Lancé au démarrage : PromoHelper":                                  scan.Check,
		"Fichier signalé : JeuGratuit_Setup.exe":                            scan.Check,
		"Fichier signalé : maj.exe":                                         scan.Check,
		"Proxy activé":                                                      scan.Check,
		"Site de sécurité bloqué : www.malwarebytes.com":                    scan.Check,
		"Site redirigé : www.example.org":                                   scan.Check,
		"Serveur DNS imposé : 203.0.113.53,203.0.113.54":                    scan.Check,
		"Chrome : Chrome / HomepageLocation":                                scan.Detected,
		"Chrome : ExtensionInstallForcelist / 1":                            scan.Check,
		"Chrome : extension « Recherche Facile (démo) »":                    scan.Check,
		"Chrome : page d'accueil ou recherche détournée":                    scan.Detected,
		"Firefox : browser.startup.homepage":                                scan.Detected,
		"Raccourci Chrome modifié":                                          scan.Detected,
		"Lancé au démarrage : Aide":                                         scan.Check,
		"Ouverture de session modifiée : Userinit":                          scan.Check,
		"Bibliothèque imposée aux programmes":                               scan.Check,
		"Programme détourné : regedit.exe":                                  scan.Check,
		"Module d'Internet Explorer {0a0a0a0a-1111-2222-3333-444444444444}": scan.Check,
		"Internet Explorer : Start Page":                                    scan.Detected,
		"Internet Explorer : moteur de recherche":                           scan.Detected,
		`Tâche \OpenOffers`:                                                 scan.Check,
	}
	for _, f := range rep.Findings {
		level, ok := want[f.Title]
		if !ok {
			t.Errorf("résultat inattendu : %s : %s", f.Title, f.Detail)
			continue
		}
		if f.Level != level {
			t.Errorf("%s : niveau %s, attendu %s", f.Title, f.Level, level)
		}
		if len(f.Actions) == 0 && f.Category != "Réglages de navigateur" {
			t.Errorf("%s : non réparable : %s", f.Title, f.Advice)
		}
		delete(want, f.Title)
	}
	for title := range want {
		t.Errorf("non trouvé : %s", title)
	}
}

// The list of extensions must never hold widely used legitimate ones.
func TestExtensionList(t *testing.T) {
	n := 0
	for _, f := range rules.Default().Families {
		n += len(f.Extensions)
		if len(f.Extensions) > 0 && f.Verified {
			t.Errorf("%s : cette liste contient des faux positifs, elle ne peut pas être vérifiée", f.Name)
		}
		for _, id := range []string{
			"cjpalhdlnbpafiamejdnhcphjbkeiagm", "ddkjiahejlhfcafbddmgiahcphecmpfh", // uBlock Origin, Lite
			"cfhdojbkjhnklbpkdaibdccddilifddb", "gighmmpiobklfepjocnamgkkbiglidom", // Adblock Plus, AdBlock
			"nngceckbapebfimnlniiiahkandclblb", "hdokiejnpimakedhajhdlcegeplioahd", // Bitwarden, LastPass
			"ghbmnnjooekpmoecnnnilnnbdlolhkhi", "nmmhkkegccagdldgiimedpiccmgmieda", // Google Docs, payments
			"aeblfdkhhhdcdjpifhhbdiojplfjncoa", "eimadpbcbfnmbkopoojfekhnkhdbieeh", // 1Password, Dark Reader
		} {
			if slices.Contains(f.Extensions, id) {
				t.Errorf("extension légitime dans %s : %s", f.Name, id)
			}
		}
	}
	if n < 3000 {
		t.Errorf("seulement %d extensions", n)
	}
}

func TestListedExtension(t *testing.T) {
	m, sys := fake.New()
	var fam rules.Family
	for _, f := range rules.Default().Families {
		if len(f.Extensions) > 0 {
			fam = f
		}
	}
	m.AddFile(sys.Env.LocalAppData+`\Google\Chrome\User Data\Default\Extensions\`+fam.Extensions[0]+`\1.0_0\manifest.json`, `{"name":"Essai"}`)
	rep := scan.Run(sys, rules.Default())
	if len(rep.Findings) != 1 || rep.Findings[0].Level != scan.Check || len(rep.Findings[0].Actions) != 1 || !strings.Contains(rep.Findings[0].Advice, "MalExt Sentry") {
		t.Errorf("extension signalée : %+v", rep.Findings)
	}
}

func TestNoAntivirus(t *testing.T) {
	m, sys := fake.Demo()
	m.NoAntivirus = true
	rep := scan.Run(sys, rules.Default())
	n := 0
	for _, w := range rep.Warnings {
		if strings.Contains(w, "Defender") {
			n++
		}
	}
	if n != 1 || len(rep.Errors) > 0 {
		t.Errorf("sans antivirus : %v %v", rep.Warnings, rep.Errors)
	}
}

// A file that makes the antivirus fail is reported, and the others are still
// checked.
func TestAntivirusFailsOnOneFile(t *testing.T) {
	m, sys := fake.Demo()
	m.AntivirusFails = `C:\Program Files\PromoHelper\promo.exe`
	rep := scan.Run(sys, rules.Default())
	if len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0], "promo.exe") {
		t.Errorf("erreurs : %v", rep.Errors)
	}
	if !slices.ContainsFunc(rep.Findings, func(f scan.Finding) bool { return f.Category == "Téléchargements" }) {
		t.Error("la vérification s'est arrêtée")
	}
}

// Only the files directly in the system folders are taken as safe.
func TestSystemFolder(t *testing.T) {
	for path, want := range map[string]int{
		`C:\Windows\System32\a.exe`:               0,
		`C:\Windows\System32\Tasks\a.exe`:         1,
		`C:\Windows\System32\..\Temp2\a.exe`:      1,
		`C:\Windows\System32\..\..\Users\x\a.exe`: 1,
		`D:\Windows\System32\a.exe`:               1,
		"C:\\Window\u017f\\System32\\a.exe":       1,
		`C:\Program Files\x\a.exe`:                1,
	} {
		m, sys := fake.New()
		m.AddFile(path, "x")
		m.Threats[strings.ToLower(winpath.Clean(path))] = "PUA:Win32/Essai"
		k := sysapi.Key{Path: `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, View: 64}
		if err := sys.Reg.SetValue(k, sysapi.StringValue("x", `"`+path+`"`)); err != nil {
			t.Fatal(err)
		}
		if n := len(scan.Run(sys, rules.Default()).Findings); n != want {
			t.Errorf("%s : %d résultat, attendu %d", path, n, want)
		}
	}
}

// However the command line is written, its program is checked.
func TestProgramOfCommandLine(t *testing.T) {
	const bad = `C:\Outils\node.js\x.com\mon prog.exe`
	for _, cmd := range []string{
		`"` + bad + `" /tray`, bad, bad + ` -x`, `C:/Outils/node.js/x.com/mon prog.exe /a`,
		`cmd.exe /c start "" "` + bad + `"`, `C:\Windows\System32\rundll32.exe "` + bad + `",Entry`,
		`"C:\Outils\node.js\x.com\mon prog"`,
	} {
		m, sys := fake.New()
		m.AddFile(bad, "x")
		m.Threats[strings.ToLower(bad)] = "PUA:Win32/Essai"
		k := sysapi.Key{Path: `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, View: 64}
		if err := sys.Reg.SetValue(k, sysapi.StringValue("x", cmd)); err != nil {
			t.Fatal(err)
		}
		if rep := scan.Run(sys, rules.Default()); len(rep.Findings) != 1 || !strings.Contains(rep.Findings[0].Advice, "PUA:Win32/Essai") {
			t.Errorf("%s : %+v", cmd, rep.Findings)
		}
	}
}

const badThreat = "PUA:Win32/Essai"

// runWith scans a machine that starts cmd and where bad is a known threat.
func runWith(t *testing.T, bad, cmd string) *scan.Report {
	t.Helper()
	m, sys := fake.New()
	m.AddFile(bad, "x")
	m.Threats[strings.ToLower(bad)] = badThreat
	k := sysapi.Key{Path: `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, View: 64}
	if err := sys.Reg.SetValue(k, sysapi.StringValue("x", cmd)); err != nil {
		t.Fatal(err)
	}
	return scan.Run(sys, rules.Default())
}

// A program can have any extension, or a name close to another one.
func TestUnusualPrograms(t *testing.T) {
	const dat = `C:\Program Files\X Y\evil.dat`
	for _, c := range [][2]string{
		{dat, dat}, {dat, dat + " -k x y"}, {dat, `cmd.exe /c "` + dat + ` -k"`},
		{dat, `rundll32.exe ` + dat + `,Entry`},
		{`C:\X\s.exe`, "C:\\X\\\u017f.exe C:\\X\\s.exe"},
		{`C:\Windows\System32\%V%.exe`, `C:\Windows\System32\%V%.exe`},
	} {
		if rep := runWith(t, c[0], c[1]); len(rep.Findings) != 1 || !strings.Contains(rep.Findings[0].Advice, badThreat) {
			t.Errorf("%s : %+v", c[1], rep.Findings)
		}
	}

	m, sys := fake.New()
	m.AddFile(dat, "x")
	m.Threats[strings.ToLower(dat)] = badThreat
	m.AddService(sysapi.Service{Name: "Essai", Binary: `C:\Program`, Command: dat + " -k", Start: sysapi.StartAuto})
	m.AddFile(`C:\Windows\System32\Tasks\Essai`, `<Task><Actions><Exec><Command>`+dat+`</Command><Arguments>-k</Arguments></Exec></Actions></Task>`)
	if rep := scan.Run(sys, rules.Default()); len(rep.Findings) != 2 {
		t.Errorf("service et tâche : %+v", rep.Findings)
	}
}

// A huge command line is reported and does not slow the scan down.
func TestHugeCommandLine(t *testing.T) {
	const bad = `C:\X\evil.exe`
	start := time.Now()
	for _, junk := range []string{strings.Repeat(`%a%\b.exe `, 100000), strings.Repeat(`C:\a b.exe `, 100000), `C:\` + strings.Repeat("a ", 500000)} {
		rep := runWith(t, bad, junk+bad)
		if len(rep.Findings) != 1 || !strings.Contains(rep.Findings[0].Advice, "anormalement longue") {
			t.Errorf("%.20s : %d résultat(s)", junk, len(rep.Findings))
		}
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("trop lent : %s", d)
	}
	const dat = `C:\X\evil.dat`
	if rep := runWith(t, dat, `C:\X\a`+strings.Repeat(" ", 5000)+`b\..\evil.dat -k`); len(rep.Findings) != 1 || !strings.Contains(rep.Findings[0].Advice, badThreat) {
		t.Errorf("programme caché derrière des espaces : %+v", rep.Findings)
	}
	args := strings.Repeat(" --option=valeur", 100)
	if rep := runWith(t, bad, `"C:\Program Files\Bon\bon.exe"`+args); len(rep.Findings) != 0 {
		t.Errorf("ligne ordinaire signalée : %+v", rep.Findings)
	}
}

// Many candidates that fail give one error, and one check that the antivirus
// still works.
func TestAntivirusFailsOften(t *testing.T) {
	_, sys := fake.New()
	probes := 0
	sys.Antivirus = func(p string, _ bool) (string, error) {
		if strings.HasSuffix(p, "explorer.exe") {
			probes++
			return "", nil
		}
		return "", errors.New("accès refusé (test)")
	}
	for name, file := range map[string]string{"x": "x", "y": "y", "z": "x"} {
		k := sysapi.Key{Path: `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, View: 64}
		if err := sys.Reg.SetValue(k, sysapi.StringValue(name, `C:\`+file+` a b c d.exe -k`)); err != nil {
			t.Fatal(err)
		}
	}
	rep := scan.Run(sys, rules.Default())
	if probes != 1 || len(rep.Errors) != 3 {
		t.Fatalf("%d contrôle(s), erreurs : %v", probes, rep.Errors)
	}
	// Every entry is named, even when its file already failed for another one.
	for _, name := range []string{"x", "y", "z"} {
		if !slices.ContainsFunc(rep.Errors, func(e string) bool {
			return strings.HasPrefix(e, "Lancé au démarrage : "+name+" : ") && strings.Contains(e, "autres chemins")
		}) {
			t.Errorf("%s non signalé : %v", name, rep.Errors)
		}
	}
}

func TestCleanMachine(t *testing.T) {
	m, sys := fake.New()
	const nt = `\SOFTWARE\Microsoft\Windows NT\CurrentVersion\`
	const id = `{1FD49718-1D00-4B19-AF5F-070AF6D5D54C}`
	const dll = `C:\Program Files (x86)\Microsoft\Edge\Application\BHO\ie_to_edge_bho.dll`
	m.AddFile(dll, "x")
	for _, v := range []struct {
		path string
		view int
		v    sysapi.Value
	}{
		{"HKLM" + nt + "Winlogon", 64, sysapi.StringValue("Shell", "Explorer.exe")},
		{"HKLM" + nt + "Winlogon", 64, sysapi.StringValue("Userinit", `C:\WINDOWS\system32\userinit.exe,`)},
		{"HKLM" + nt + "Windows", 64, sysapi.StringValue("AppInit_DLLs", "")},
		{"HKCU" + nt + "Windows", 64, sysapi.StringValue("Device", "PDF,winspool,Ne00:")},
		{"HKLM" + nt + `Image File Execution Options\svchost.exe`, 64, sysapi.DWORDValue("MitigationOptions", 1)},
		{`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects\` + id, 32, sysapi.StringValue("", "IEToEdge BHO")},
		{`HKLM\SOFTWARE\Classes\CLSID\` + id + `\InprocServer32`, 32, sysapi.StringValue("", dll)},
		{`HKCU\SOFTWARE\Microsoft\Internet Explorer\Main`, 64, sysapi.StringValue("Start Page", "http://go.microsoft.com/fwlink/p/?LinkId=255141")},
		{`HKCU\SOFTWARE\Microsoft\Internet Explorer\SearchScopes\{0633EE93-D776-472f-A0FF-E1416B8B2E3A}`, 64, sysapi.StringValue("URL", "http://www.bing.com/search?q={searchTerms}")},
	} {
		if err := sys.Reg.SetValue(sysapi.Key{Path: v.path, View: v.view}, v.v); err != nil {
			t.Fatal(err)
		}
	}
	if rep := scan.Run(sys, rules.Default()); len(rep.Findings)+len(rep.Errors) > 0 {
		t.Errorf("machine propre : %v %v", rep.Findings, rep.Errors)
	}
}

// A rule that targets a protected item is reported but cannot be applied.
func TestBadRule(t *testing.T) {
	m, sys := fake.New()
	m.AddFile(`C:\Program Files\Windows Defender\MsMpEng.exe`, "x")
	set, err := rules.Parse([]byte(`{"schema":1,"version":2,"families":[{"name":"Erreur","verified":true,"sources":["test"],"paths":["%ProgramFiles%\\Windows Defender"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	rep := scan.Run(sys, set)
	if len(rep.Findings) != 1 || len(rep.Findings[0].Actions) != 0 || !strings.Contains(rep.Findings[0].Advice, "protégé") {
		t.Errorf("garde-fou absent : %+v", rep.Findings)
	}
}

func TestLookalikeDomain(t *testing.T) {
	_, sys := fake.New()
	k := sysapi.Key{Path: `HKCU\SOFTWARE\Policies\Google\Chrome`, View: 64}
	for host, want := range map[string]scan.Level{
		"search.conduit.com": scan.Detected, "a.search.conduit.com": scan.Detected,
		"research.conduit.com": scan.Check, "search.conduit.com.example.org": scan.Check,
	} {
		if err := sys.Reg.SetValue(k, sysapi.StringValue("HomepageLocation", "https://"+host+"/")); err != nil {
			t.Fatal(err)
		}
		rep := scan.Run(sys, rules.Default())
		if len(rep.Findings) != 1 || rep.Findings[0].Level != want {
			t.Errorf("%s : %+v", host, rep.Findings)
		}
	}
}

func TestRulesValidation(t *testing.T) {
	for _, family := range []string{
		`{"name":"x"}`,
		`{"name":"x","sources":["s"],"paths":["C:\\Windows"]}`,
		`{"name":"x","sources":["s"],"paths":["%AppData%\\*"]}`,
		`{"name":"x","sources":["s"],"paths":["%AppData%\\"]}`,
		`{"name":"x","sources":["s"],"domains":["com"]}`,
		`{"name":"x","sources":["s"],"registry":["HKCR\\x"]}`,
		`{"name":"x","sources":["s"],"services":[""]}`,
	} {
		if _, err := rules.Parse([]byte(`{"schema":1,"version":1,"families":[` + family + `]}`)); err == nil {
			t.Errorf("règle acceptée : %s", family)
		}
	}
	if _, err := rules.Parse([]byte(`{"schema":99,"version":1}`)); err == nil {
		t.Error("format futur accepté")
	}
}

// The usual programs of a session can be written in several ways.
func TestLogon(t *testing.T) {
	for _, c := range []struct {
		hive, name, text string
		want             int
	}{
		{"HKLM", "Shell", `C:\Windows\explorer.exe`, 0},
		{"HKLM", "Shell", `%SystemRoot%\explorer.exe`, 0},
		{"HKLM", "Shell", `explorer.exe, C:\x\a.exe`, 1},
		{"HKLM", "Shell", `C:\x\explorer.exe`, 1},
		{"HKLM", "Userinit", `userinit.exe`, 0},
		{"HKLM", "Userinit", `%windir%\system32\userinit.exe,`, 0},
		{"HKLM", "Userinit", `C:\Windows\userinit.exe,`, 1},
		{"HKLM", "Userinit", `C:\Windows\system32\userinit.exe C:\x\a.exe`, 1},
		{"HKLM", "Shell", "C:\\Window\u017f\\explorer.exe", 1},
		{"HKLM", "Userinit", "C:\\Windows\\\u017fystem32\\userinit.exe,", 1},
		{"HKLM", "Userinit", "u\u017ferinit.exe", 1},
		{"HKCU", "Shell", `explorer.exe`, 0},
		{"HKCU", "Shell", `C:\x\a.exe`, 1},
	} {
		_, sys := fake.New()
		k := sysapi.Key{Path: c.hive + `\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, View: 64}
		if err := sys.Reg.SetValue(k, sysapi.StringValue(c.name, c.text)); err != nil {
			t.Fatal(err)
		}
		rep := scan.Run(sys, rules.Default())
		if len(rep.Findings) != c.want || c.want == 1 && len(rep.Findings[0].Actions) != 1 {
			t.Errorf("%s %s = %s : %+v", c.hive, c.name, c.text, rep.Findings)
		}
	}
}

// Every built-in rule must be repairable, and reported once.
func TestBuiltInRules(t *testing.T) {
	for _, fam := range rules.Default().Families {
		for _, p := range fam.Registry {
			_, sys := fake.New()
			k := sysapi.Key{Path: p, View: 64}
			if err := sys.Reg.SetValue(k, sysapi.StringValue("", "x")); err != nil {
				t.Fatal(err)
			}
			rep := scan.Run(sys, rules.Default())
			if len(rep.Findings) != 1 || len(rep.Findings[0].Actions) != 1 || rep.Findings[0].Family != fam.Name {
				t.Errorf("%s : %+v", p, rep.Findings)
			}
		}
		for _, p := range fam.Paths {
			m, sys := fake.New()
			full := sys.Env.Expand(p)[0]
			m.AddFile(full+`\x`, "x")
			n := 0
			for _, f := range scan.Run(sys, rules.Default()).Findings {
				if len(f.Actions) == 1 && f.Family == fam.Name {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%s : %d résultats", p, n)
			}
		}
	}
}

// OneBrowser as seen on a real PC.
func TestOneBrowser(t *testing.T) {
	m, sys := fake.New()
	m.AddFile(sys.Env.LocalAppData+`\OB\Application\OneBrowser.exe`, "x")
	for _, p := range []string{`HKCU\SOFTWARE\OneBrowser`, `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OB`} {
		if err := sys.Reg.SetValue(sysapi.Key{Path: p, View: 64}, sysapi.StringValue("DisplayName", "OneBrowser")); err != nil {
			t.Fatal(err)
		}
	}
	rep := scan.Run(sys, rules.Default())
	if len(rep.Findings) != 4 || rep.Findings[0].Level != scan.Detected || rep.Findings[1].Level != scan.Detected || rep.Findings[2].Level != scan.Check {
		t.Fatalf("OneBrowser : %+v", rep.Findings)
	}
	s, err := (&repair.Engine{Sys: sys}).Repair(rep.Findings)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range s.Records {
		if r.State != repair.Done {
			t.Errorf("%s : %s", r.Text, r.Error)
		}
	}
	if _, err := (&repair.Engine{Sys: sys}).Restore(s.ID, nil); err != nil {
		t.Errorf("restauration : %v", err)
	}
	if after := scan.Run(sys, rules.Default()); len(after.Findings) != 4 {
		t.Errorf("après restauration : %+v", after.Findings)
	}
}

func TestDownloadsElsewhere(t *testing.T) {
	m, sys := fake.New()
	sys.Env.Downloads = `D:\Downloads`
	m.AddFile(`D:\Downloads\a.exe`, "x")
	m.Threats[`d:\downloads\a.exe`] = badThreat
	if rep := scan.Run(sys, rules.Default()); len(rep.Findings) != 1 {
		t.Errorf("téléchargements : %+v", rep)
	}
}

// The extension of Adobe Acrobat is not reported when it comes from the store.
func TestAcrobat(t *testing.T) {
	_, sys := fake.New()
	k := sysapi.Key{Path: `HKLM\SOFTWARE\Google\Chrome\Extensions\efaidnbmnnnibpcajpcglclefindmkaj`, View: 32}
	for i, name := range []string{"update_url", "path"} {
		if err := sys.Reg.SetValue(k, sysapi.StringValue(name, "x")); err != nil {
			t.Fatal(err)
		}
		if rep := scan.Run(sys, rules.Default()); len(rep.Findings) != i {
			t.Errorf("%s : %+v", name, rep.Findings)
		}
	}
}

// localOnly fails the test when a network path is opened.
type localOnly struct {
	sysapi.FS
	t *testing.T
}

func (l localOnly) RealPath(p string) (string, error) {
	if strings.HasPrefix(p, `\\`) {
		l.t.Errorf("chemin réseau ouvert : %s", p)
	}
	return l.FS.RealPath(p)
}

// The library of a module can be written, or hidden, in several ways.
func TestModules(t *testing.T) {
	const id = `{0a0a0a0a-1111-2222-3333-444444444444}`
	const good, bad = `C:\Program Files\Bon\bon.dll`, `C:\Program Files\Mauvais\mauvais.dll`
	for _, c := range []struct {
		name, machine, user, codeBase string
		want                          int
	}{
		{"ordinaire", good, "", "", 0},
		{"machine", bad, "", "", 1},
		{"utilisateur", good, bad, "", 1},
		{"remplacé", good, `C:\Autre\a.dll`, "", 1},
		{"identique", good, strings.ToUpper(good), "", 0},
		{"variable", `%LOCALAPPDATA%\x\a.dll`, "", "", 1},
		{"profil", `"%USERPROFILE%\AppData\Roaming\x\a.dll"`, "", "", 1},
		{"barres", `C:/Users/Demo/AppData/Local/x/a.dll`, "", "", 1},
		{"détour", `C:\Program Files\..\Users\Demo\AppData\Local\a.dll`, "", "", 1},
		{"inconnue", `%AILLEURS%\a.dll`, "", "", 1},
		{"système", `%SystemRoot%\System32\a.dll`, "", "", 0},
		{"lien", `C:\Lien\a.dll`, "", "", 1},
		{"réseau", `\\serveur\partage\a.dll`, "", "", 1},
		{"réseau, barres", `//serveur/partage/a.dll`, "", "", 1},
		{"réseau, adresse", `mscoree.dll`, "", "file://serveur/partage/a.dll", 1},
		{"chemin littéral", `\\?\C:\Program Files\Bon\bon.dll`, "", "", 1},
		{"lettres voisines", `C:\Program Files\Autres\a.dll`, "C:\\Program Files\\Autre\u017f\\a.dll", "", 1},
		{".NET", `mscoree.dll`, "", "file:///C:/Users/Demo/AppData/Local/x/a.dll", 1},
		{".NET ordinaire", `mscoree.dll`, "", "file:///C:/Program Files/Bon/bon.dll", 0},
	} {
		m, sys := fake.New()
		m.AddFile(good, "x")
		m.AddFile(bad, "x")
		m.Threats[strings.ToLower(bad)] = badThreat
		m.AddFile(`C:\Lien\a.dll`, "x")
		m.Links[strings.ToLower(`C:\Lien`)] = sys.Env.LocalAppData + `\x`
		sys.FS = localOnly{sys.FS, t}
		set := func(path, name, text string) {
			if text == "" {
				return
			}
			if err := sys.Reg.SetValue(sysapi.Key{Path: path, View: 32}, sysapi.StringValue(name, text)); err != nil {
				t.Fatal(err)
			}
		}
		const class = `\SOFTWARE\Classes\CLSID\` + id + `\InprocServer32`
		set(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects\`+id, "", "x")
		set("HKLM"+class, "", c.machine)
		set("HKLM"+class, "CodeBase", c.codeBase)
		set("HKCU"+class, "", c.user)
		if rep := scan.Run(sys, rules.Default()); len(rep.Findings) != c.want || len(rep.Errors) > 0 {
			t.Errorf("%s : %+v %v", c.name, rep.Findings, rep.Errors)
		}
	}
}

// A rule must match the folder of a module however its path is written.
func TestModuleOfFamily(t *testing.T) {
	const id = `{0a0a0a0a-1111-2222-3333-444444444444}`
	for _, file := range []string{
		`C:\Program Files\Wajam\a.dll`, `C:/Program Files/Wajam/a.dll`, `C:\Program Files\\Wajam\a.dll`,
		`C:\Program Files\.\Wajam\a.dll`, `C:\Program Files\x\..\Wajam\a.dll`, `file:///C:/Program Files/Wajam/a.dll`,
		`%ProgramFiles%\Wajam\a.dll`, `\\?\C:\Program Files\Wajam\a.dll`,
	} {
		_, sys := fake.New()
		for path, text := range map[string]string{
			`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects\` + id: "x",
			`HKLM\SOFTWARE\Classes\CLSID\` + id + `\InprocServer32`:                                file,
		} {
			if err := sys.Reg.SetValue(sysapi.Key{Path: path, View: 64}, sysapi.StringValue("", text)); err != nil {
				t.Fatal(err)
			}
		}
		if rep := scan.Run(sys, rules.Default()); len(rep.Findings) != 1 || rep.Findings[0].Level != scan.Detected {
			t.Errorf("%s : %+v", file, rep.Findings)
		}
	}
}

// The progress only goes forward, through every step.
func TestProgress(t *testing.T) {
	_, sys := fake.Demo()
	var all []scan.Progress
	rep := scan.RunWith(sys, rules.Default(), func(p scan.Progress) { all = append(all, p) })
	step, done, details := -1, 0.0, 0
	for _, p := range all {
		if p.Step != step && p.Step != step+1 || p.Done < done || p.Done > 1 {
			t.Errorf("après l'étape %d (%v) : %+v", step, done, p)
		}
		step, done = p.Step, p.Done
		if p.Detail != "" {
			details++
		}
	}
	end := all[len(all)-1]
	if end.Done != 1 || end.Step != len(end.Steps)-1 || end.Found != len(rep.Findings) || details == 0 {
		t.Errorf("fin : %+v, %d détails", end, details)
	}
}

// Programs of the temporary and data folders are checked whatever the name
// of the folder, except the quarantine and those too deep.
func TestDataFolders(t *testing.T) {
	m, sys := fake.New()
	env := &sys.Env
	want := []string{
		env.Temp + `\nsx1.tmp\a.exe`, env.LocalAppData + `\X\Application\1.0\a.exe`, env.AppData + `\a.vbs`,
		env.LocalLow + `\X\a.exe`, env.ProgramData + `\X\a.scr`, env.Windows + `\Temp\a.exe`,
	}
	// Reported, but left as they are.
	kept := []string{env.ProgramData + `\Microsoft\X\a.exe`, env.LocalAppData + `\Packages\X\a.exe`, env.AppData + `\Microsoft\a.exe`}
	want = append(want, env.LocalAppData+`\MicrosoftUpdate\a.exe`, env.AppData+`\Windows Helper\a.exe`)
	want = append(want, kept...)
	for _, p := range append([]string{
		env.DataDir() + `\Quarantine\a.exe`,
		env.LocalAppData + `\1\2\3\4\a.exe`, env.AppData + `\X\a.txt`,
	}, want...) {
		m.AddFile(p, "x")
		m.Threats[strings.ToLower(p)] = badThreat
	}
	rep := scan.Run(sys, rules.Default())
	var got []string
	for _, f := range rep.Findings {
		if (len(f.Actions) == 0) != slices.Contains(kept, f.Detail) || f.Level != scan.Check {
			t.Errorf("%s : %+v", f.Detail, f)
		}
		got = append(got, f.Detail)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("trouvé %q, attendu %q", got, want)
	}
}

// A file whose name holds a variable is asked about as it is, and one that the
// antivirus does not find although it is there is not called clean.
func TestLiteralNames(t *testing.T) {
	m, sys := fake.New()
	p := sys.Env.Temp + `\%TEMP%.exe`
	m.AddFile(p, "x")
	sys.Antivirus = func(path string, literal bool) (string, error) {
		if path == p && literal {
			return badThreat, nil
		}
		return "", sysapi.ErrNotExist
	}
	if rep := scan.Run(sys, rules.Default()); len(rep.Findings) != 1 {
		t.Errorf("nom avec une variable : %+v", rep)
	}
	sys.Antivirus = func(string, bool) (string, error) { return "", sysapi.ErrNotExist }
	if rep := scan.Run(sys, rules.Default()); len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0], "%TEMP%.exe") {
		t.Errorf("fichier introuvable : %+v", rep)
	}
}

// An answer for one reading of a path does not hold for the other.
func TestBothReadings(t *testing.T) {
	m, sys := fake.New()
	p := sys.Env.LocalAppData + `\100%TEMP%\a.exe`
	m.AddFile(p, "x")
	sys.Antivirus = func(path string, literal bool) (string, error) {
		if literal && strings.EqualFold(path, p) {
			return badThreat, nil
		}
		return "", sysapi.ErrNotExist
	}
	run := sysapi.Key{Path: `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, View: 64}
	if err := sys.Reg.SetValue(run, sysapi.StringValue("a", `"`+p+`"`)); err != nil {
		t.Fatal(err)
	}
	categories := map[string]bool{}
	for _, f := range scan.Run(sys, rules.Default()).Findings {
		categories[f.Category] = strings.Contains(f.Advice, badThreat)
	}
	if len(categories) != 2 || !categories["Démarrage"] || !categories["Fichiers"] {
		t.Errorf("trouvé : %v", categories)
	}
}

// oddNames lists a file and a folder that ordinary calls cannot open.
type oddNames struct {
	sysapi.FS
	dir string
}

func (o oddNames) ReadDir(p string) ([]sysapi.Entry, error) {
	if winpath.Equal(p, o.dir) {
		return []sysapi.Entry{{Name: "a.exe."}, {Name: "b ", Dir: true}, {Name: "c.txt."}}, nil
	}
	return o.FS.ReadDir(p)
}

func TestOddNames(t *testing.T) {
	_, sys := fake.New()
	sys.FS = oddNames{sys.FS, sys.Env.AppData}
	if rep := scan.Run(sys, rules.Default()); len(rep.Errors) != 2 || !strings.Contains(rep.Errors[0], `"a.exe."`) || !strings.Contains(rep.Errors[1], `"b "`) {
		t.Errorf("noms inhabituels : %q", rep.Errors)
	}
}
