package scan

import (
	"regexp"
	"strings"

	"netclair/internal/guard"
	"netclair/internal/sysapi"
	"netclair/internal/winpath"
)

const windowsNT = `\SOFTWARE\Microsoft\Windows NT\CurrentVersion\`

// value reads a registry value. ok is false when it is missing or empty.
func (s *scanner) value(k sysapi.Key, name string) (v sysapi.Value, ok bool) {
	v, err := s.sys.Reg.GetValue(k, name)
	return v, !s.fail(err) && strings.TrimSpace(v.Text()) != ""
}

// hidden reports a value that starts a program from a place that few people
// look at. It is reported even when nothing else speaks against it.
func (s *scanner) hidden(title string, k sysapi.Key, v sysapi.Value, a guard.Action, why string) {
	cmd := v.Text()
	a.Key, a.Expect = k, &v
	if a.Kind == guard.RegDelete {
		a.ValueName = v.Name
	}
	f := Finding{Category: "Registre", Title: title, Detail: k.String() + " [" + v.Name + "] = " + cmd, Actions: []guard.Action{a}}
	s.judge(f, s.familyOf(cmd), cmd, strings.TrimSpace(why+" "+s.suspicious(cmd)))
}

// logon looks at the programs that Windows starts with the session, and at the
// libraries that it loads into programs.
func (s *scanner) logon() {
	winlogon := sysapi.Key{Path: "HKLM" + windowsNT + "Winlogon", View: 64}
	for name, normal := range guard.WinlogonDefaults(&s.sys.Env) {
		if v, ok := s.value(winlogon, name); ok && !s.normalLogon(v.Text(), normal) {
			set := sysapi.StringValue(name, normal)
			s.hidden("Ouverture de session modifiée : "+name, winlogon, v, guard.Action{Kind: guard.RegSet, Set: &set},
				"Windows lance ici autre chose que son programme habituel. Normal sur une borne ou avec un autre bureau que celui de Windows.")
		}
	}
	user := sysapi.Key{Path: "HKCU" + windowsNT + "Winlogon", View: 64}
	if v, ok := s.value(user, "Shell"); ok && !s.normalLogon(v.Text(), "explorer.exe") {
		s.hidden("Ouverture de session modifiée : Shell", user, v, guard.Action{Kind: guard.RegDelete},
			"Ce réglage remplace le bureau de Windows. Normal si vous avez installé un autre bureau.")
	}

	old := sysapi.Key{Path: "HKCU" + windowsNT + "Windows", View: 64}
	for _, name := range []string{"Load", "Run"} {
		if v, ok := s.value(old, name); ok {
			set := sysapi.StringValue(name, "")
			s.hidden("Démarrage caché : "+name, old, v, guard.Action{Kind: guard.RegSet, Set: &set},
				"Ancien réglage de démarrage, presque jamais utilisé par un logiciel récent.")
		}
	}
	for _, view := range views("HKLM" + windowsNT) {
		k := sysapi.Key{Path: "HKLM" + windowsNT + "Windows", View: view}
		if v, ok := s.value(k, "AppInit_DLLs"); ok {
			why := "Cette bibliothèque est chargée dans presque tous les programmes. Utilisé par quelques pilotes et logiciels anciens."
			if on, ok := s.value(k, "LoadAppInit_DLLs"); !ok || on.Text() == "0" {
				why += " Réglage actuellement inactif."
			}
			set := sysapi.StringValue(v.Name, "")
			s.hidden("Bibliothèque imposée aux programmes", k, v, guard.Action{Kind: guard.RegSet, Set: &set}, why)
		}
	}
}

// normalLogon compares a list of programs with the usual one, which can be
// written with or without its folder and the final comma.
func (s *scanner) normalLogon(text, normal string) bool {
	normal = strings.TrimSuffix(normal, ",")
	base := winpath.Base(normal)
	allowed := []string{base, normal, winpath.Join(s.sys.Env.Windows, base)}
	if !strings.EqualFold(base, "explorer.exe") {
		allowed = allowed[:2]
	}
	n := 0
	for _, p := range strings.Split(text, ",") {
		p = strings.Trim(strings.TrimSpace(p), `"`)
		if p == "" {
			continue
		}
		for _, name := range []string{"%systemroot%", "%windir%"} {
			if len(p) > len(name) && strings.EqualFold(p[:len(name)], name) {
				p = s.sys.Env.Windows + p[len(name):]
			}
		}
		if !contains(allowed, p) {
			return false
		}
		n++
	}
	return n > 0
}

// diverted looks at the programs that Windows starts in place of others.
func (s *scanner) diverted() {
	// Both views share this key.
	root := sysapi.Key{Path: "HKLM" + windowsNT + "Image File Execution Options", View: 64}
	debugger := func(k sysapi.Key, exe string) {
		if v, ok := s.value(k, "Debugger"); ok {
			s.hidden("Programme détourné : "+exe, k, v, guard.Action{Kind: guard.RegDelete},
				"Windows lance un autre programme à la place de "+exe+". Normal avec un outil comme Process Explorer, qui remplace le Gestionnaire des tâches.")
		}
	}
	exes, err := s.sys.Reg.SubKeys(root)
	if !s.fail(err) {
		for _, exe := range exes {
			k := root.Sub(exe)
			debugger(k, exe)
			filters, err := s.sys.Reg.SubKeys(k) // settings for one full path
			if s.fail(err) {
				continue
			}
			for _, f := range filters {
				debugger(k.Sub(f), exe)
			}
		}
	}
	root = sysapi.Key{Path: "HKLM" + windowsNT + "SilentProcessExit", View: 64}
	exes, err = s.sys.Reg.SubKeys(root)
	if s.fail(err) {
		return
	}
	for _, exe := range exes {
		if v, ok := s.value(root.Sub(exe), "MonitorProcess"); ok {
			s.hidden("Programme lancé à la fermeture de "+exe, root.Sub(exe), v, guard.Action{Kind: guard.RegDelete},
				"Réglage réservé au dépannage de logiciels.")
		}
	}
}

var classID = regexp.MustCompile(`^\{[0-9A-Fa-f-]{36}\}$`)

// internetExplorer looks at its modules and pages. Old programs and the
// Internet Explorer mode of Edge still use them.
func (s *scanner) internetExplorer() {
	known := map[string]bool{} // already reported by knownItems
	for _, fam := range s.rules.Families {
		for _, k := range fam.Registry {
			known[strings.ToLower(k)] = true
		}
	}
	for _, root := range []string{"HKLM", "HKCU"} {
		bho := root + `\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`
		ie := root + `\SOFTWARE\Microsoft\Internet Explorer\`
		for _, view := range views(bho) {
			k := sysapi.Key{Path: bho, View: view}
			ids, err := s.sys.Reg.SubKeys(k)
			if !s.fail(err) {
				for _, id := range ids {
					if classID.MatchString(id) && !known[strings.ToLower(k.Sub(id).Path)] {
						s.module("Module d'Internet Explorer", id, k.Sub(id), guard.Action{Kind: guard.RegKeyDelete, Key: k.Sub(id)})
					}
				}
			}

			k = sysapi.Key{Path: ie + "Toolbar", View: view}
			vals, err := s.sys.Reg.Values(k)
			if !s.fail(err) {
				for _, v := range vals {
					if classID.MatchString(v.Name) {
						s.module("Barre d'outils d'Internet Explorer", v.Name, k, guard.Action{Kind: guard.RegDelete, Key: k, ValueName: v.Name, Expect: &v})
					}
				}
			}

			k = sysapi.Key{Path: ie + "Main", View: view}
			for _, name := range guard.PageValues {
				if v, ok := s.value(k, name); ok {
					if fam := s.familyOf(v.Text()); fam != nil {
						s.addFamily(fam, Finding{Category: "Réglages de navigateur", Title: "Internet Explorer : " + name, Detail: k.String() + " = " + v.Text(),
							Actions: []guard.Action{{Kind: guard.RegDelete, Key: k, ValueName: v.Name, Expect: &v}}})
					}
				}
			}

			k = sysapi.Key{Path: ie + "SearchScopes", View: view}
			ids, err = s.sys.Reg.SubKeys(k)
			if s.fail(err) {
				continue
			}
			for _, id := range ids {
				if v, ok := s.value(k.Sub(id), "URL"); ok {
					if fam := s.familyOf(v.Text()); fam != nil {
						s.addFamily(fam, Finding{Category: "Réglages de navigateur", Title: "Internet Explorer : moteur de recherche", Detail: k.Sub(id).String() + " = " + v.Text(),
							Actions: []guard.Action{{Kind: guard.RegKeyDelete, Key: k.Sub(id)}}})
					}
				}
			}
		}
	}
}

// module judges the library of a class registered in Internet Explorer.
func (s *scanner) module(title, id string, k sysapi.Key, a guard.Action) {
	var dll string
	for _, root := range []string{"HKLM", "HKCU"} {
		class := sysapi.Key{Path: root + `\SOFTWARE\Classes\CLSID\` + id + `\InprocServer32`, View: k.View}
		if v, ok := s.value(class, ""); ok {
			dll = v.Text()
			break
		}
	}
	if dll == "" {
		return // a leftover that does nothing
	}
	why := ""
	lower := strings.ToLower(dll)
	for _, dir := range []string{s.sys.Env.LocalAppData, s.sys.Env.AppData, s.sys.Env.LocalLow, s.sys.Env.Temp} {
		if dir != "" && strings.HasPrefix(lower, strings.ToLower(dir)+`\`) {
			why = "Ce module est chargé depuis un dossier utilisateur."
		}
	}
	s.judge(Finding{Category: "Registre", Title: title + " " + id, Detail: k.String() + " = " + dll, Actions: []guard.Action{a}},
		s.familyOf(dll), dll, why)
}
