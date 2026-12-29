package scan

import (
	"regexp"
	"slices"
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
		// Only ASCII letters may differ in case, as in winpath.Same.
		p = winpath.LowerASCII(s.expand(p))
		if !slices.ContainsFunc(allowed, func(a string) bool { return winpath.LowerASCII(a) == p }) {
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

// module judges the libraries of a class registered in Internet Explorer.
func (s *scanner) module(title, id string, k sysapi.Key, a guard.Action) {
	// The class of the user hides the one of the machine: look at both.
	classes := []sysapi.Key{{Path: "HKCU", View: k.View}, {Path: "HKLM", View: k.View}}
	if strings.HasPrefix(k.Path, `HKCU\`) { // read by programs of both kinds
		classes = append(classes, sysapi.Key{Path: "HKCU", View: 32}, sysapi.Key{Path: "HKLM", View: 32})
	}
	var files []string
	var user, machine string
	for _, c := range classes {
		root := c.Path
		c.Path += `\SOFTWARE\Classes\CLSID\` + id + `\InprocServer32`
		for _, name := range []string{"", "CodeBase"} { // CodeBase: the library of a .NET class
			v, ok := s.value(c, name)
			if !ok {
				continue
			}
			file := strings.Trim(strings.TrimSpace(s.expand(v.Text())), `"`)
			if len(file) > 8 && strings.EqualFold(file[:8], "file:///") {
				file = file[8:]
			}
			// Keep the path as written: Windows does not simplify all of them,
			// and tells apart letters that Unicode folding equates.
			if !slices.ContainsFunc(files, func(f string) bool { return winpath.LowerASCII(f) == winpath.LowerASCII(file) }) {
				files = append(files, file)
			}
			if name == "" && c.View == k.View {
				if root == "HKCU" {
					user = file
				} else {
					machine = file
				}
			}
		}
	}
	if len(files) == 0 {
		return // a leftover that does nothing
	}
	why := ""
	if user != "" && machine != "" && winpath.LowerASCII(user) != winpath.LowerASCII(machine) {
		why = "Un réglage de l'utilisateur remplace le fichier installé pour tout le PC."
	}
	var simple []string // rules name folders in their simplest form
	for _, file := range files {
		simple = append(simple, winpath.Clean(file))
		if strings.Contains(file, "%") {
			why = strings.TrimSpace(why + " Le chemin contient une variable inconnue.")
		} else if p := strings.ReplaceAll(file, "/", `\`); strings.HasPrefix(p, `\`) || strings.HasPrefix(strings.ToLower(p), "file:") {
			why = strings.TrimSpace(why + " Ce module est chargé depuis le réseau ou par un chemin inhabituel.")
		} else if s.inUserFolder(file) {
			why = strings.TrimSpace(why + " Ce module est chargé depuis un dossier utilisateur.")
		}
	}
	all := strings.Join(files, `" "`) // a quote ends a path
	s.judge(Finding{Category: "Registre", Title: title + " " + id, Detail: k.String() + " = " + strings.Join(files, " ; "), Actions: []guard.Action{a}},
		s.familyOf(all+`" "`+strings.Join(simple, `" "`)), all, why)
}

var localPath = regexp.MustCompile(`^[A-Za-z]:\\`)

// inUserFolder follows links and short names, when the file exists. It does not
// open network paths: that would send the account of the user to a server.
func (s *scanner) inUserFolder(file string) bool {
	file = winpath.Clean(file)
	paths := []string{file}
	if localPath.MatchString(file) {
		if real, err := s.sys.FS.RealPath(file); err == nil {
			paths = append(paths, real)
		}
	}
	for _, dir := range []string{s.sys.Env.LocalAppData, s.sys.Env.AppData, s.sys.Env.LocalLow, s.sys.Env.Temp} {
		for _, p := range paths {
			if winpath.Within(dir, p) {
				return true
			}
		}
	}
	return false
}

var variable = regexp.MustCompile(`%[^%\\/"]+%`)

// expand replaces the usual variables with the folders of the scanned user.
// The others stay.
func (s *scanner) expand(text string) string {
	e := &s.sys.Env
	return variable.ReplaceAllStringFunc(text, func(v string) string {
		dir := map[string]string{
			"systemroot": e.Windows, "windir": e.Windows, "systemdrive": e.SystemDrive,
			"userprofile": e.Profile, "public": e.Public, "appdata": e.AppData, "localappdata": e.LocalAppData,
			"temp": e.Temp, "tmp": e.Temp, "programdata": e.ProgramData, "allusersprofile": e.ProgramData,
			"programfiles": e.ProgramFiles, "programw6432": e.ProgramFiles, "programfiles(x86)": e.ProgramFilesX86,
		}[strings.ToLower(v[1:len(v)-1])]
		if dir == "" {
			return v
		}
		return dir
	})
}
