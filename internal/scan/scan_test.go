package scan_test

import (
	"slices"
	"strings"
	"testing"

	"netclair/internal/fake"
	"netclair/internal/rules"
	"netclair/internal/scan"
	"netclair/internal/sysapi"
)

func TestDemoMachine(t *testing.T) {
	_, sys := fake.Demo()
	rep := scan.Run(sys, rules.Default())
	if len(rep.Errors) > 0 {
		t.Errorf("erreurs : %v", rep.Errors)
	}
	want := map[string]scan.Level{
		"Dossier de Search Protect (ORBTR)":              scan.Detected,
		"Clé de Search Protect (ORBTR)":                  scan.Detected,
		"Service Orbiter":                                scan.Detected,
		"Lancé au démarrage : Home":                      scan.Detected,
		"Lancé au démarrage : Updater":                   scan.Check,
		"Lancé au démarrage : PromoHelper":               scan.Check,
		"Fichier signalé : JeuGratuit_Setup.exe":         scan.Check,
		"Proxy activé":                                   scan.Check,
		"Site de sécurité bloqué : www.malwarebytes.com": scan.Check,
		"Site redirigé : www.example.org":                scan.Check,
		"Serveur DNS imposé : 203.0.113.53,203.0.113.54": scan.Check,
		"Chrome : Chrome / HomepageLocation":             scan.Detected,
		"Chrome : ExtensionInstallForcelist / 1":         scan.Check,
		"Chrome : extension « Recherche Facile (démo) »": scan.Check,
		"Chrome : page d'accueil ou recherche détournée": scan.Detected,
		"Firefox : browser.startup.homepage":             scan.Detected,
		"Raccourci Chrome modifié":                       scan.Detected,
		`Tâche \OpenOffers`:                              scan.Check,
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
		if len(f.Actions) == 0 && f.Category != "Réglages de navigateur" && f.Category != "Téléchargements" {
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

func TestCleanMachine(t *testing.T) {
	_, sys := fake.New()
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
