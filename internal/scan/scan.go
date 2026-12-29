// Package scan looks for unwanted programs and hijacked settings. It never
// changes anything.
package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"netclair/internal/guard"
	"netclair/internal/rules"
	"netclair/internal/sysapi"
	"netclair/internal/winpath"
)

// Level says how sure a finding is.
type Level string

const (
	// Detected is a match with a verified rule.
	Detected Level = "detecte"
	// Check is a heuristic or an unverified rule: often legitimate.
	Check Level = "verifier"
)

// Finding is one result.
type Finding struct {
	ID       string         `json:"id"`
	Category string         `json:"category"`
	Level    Level          `json:"level"`
	Family   string         `json:"family,omitempty"`
	Title    string         `json:"title"`
	Detail   string         `json:"detail"`
	Advice   string         `json:"advice,omitempty"`
	Actions  []guard.Action `json:"actions"`
	// Browsers must be closed before the repair.
	Browsers []string `json:"browsers,omitempty"`
}

// Report is the result of a scan.
type Report struct {
	Date         time.Time `json:"date"`
	RulesVersion int       `json:"rules_version"`
	Findings     []Finding `json:"findings"`
	Warnings     []string  `json:"warnings"`
	Errors       []string  `json:"errors"`
}

type scanner struct {
	sys   *sysapi.System
	rules *rules.Set
	rep   *Report
	seen  map[string]bool

	threats  map[string]answer // antivirus answers, by lower-case path
	avStop   time.Time         // when to stop asking the antivirus
	avClosed bool
	avLate   bool // no time left for the current step
	avProbed bool // it answered about a program of Windows after a failure

	progress    func(Progress)
	now         Progress
	start, size float64 // place of the current function in the scan
}

// Run scans the machine.
func Run(sys *sysapi.System, set *rules.Set) *Report { return RunWith(sys, set, nil) }

// RunWith is Run, and calls progress, if any, as the scan goes on.
func RunWith(sys *sysapi.System, set *rules.Set, progress func(Progress)) *Report {
	s := &scanner{progress: progress, sys: sys, rules: set, seen: map[string]bool{}, threats: map[string]answer{}, rep: &Report{
		Date: time.Now(), RulesVersion: set.Version,
		Findings: []Finding{}, Errors: []string{}, Warnings: append([]string{}, sys.Env.Warnings...),
	}}
	if sys.Env.Managed {
		s.rep.Warnings = append(s.rep.Warnings, "Ce PC fait partie d'un domaine : proxy et stratégies sont sans doute voulus par l'entreprise.")
	}
	s.runSteps()
	sort.SliceStable(s.rep.Findings, func(i, j int) bool {
		return s.rep.Findings[i].Level == Detected && s.rep.Findings[j].Level != Detected
	})
	return s.rep
}

// fail records an error, unless the item simply does not exist.
func (s *scanner) fail(err error) bool {
	if err == nil {
		return false
	}
	if !errors.Is(err, sysapi.ErrNotExist) {
		s.rep.Errors = append(s.rep.Errors, err.Error())
	}
	return true
}

func (s *scanner) add(f Finding) {
	for _, a := range f.Actions {
		if err := guard.Check(s.sys, a); err != nil {
			f.Actions = nil
			f.Advice = strings.TrimSpace(f.Advice + " Pas de réparation automatique : " + err.Error() + ".")
			break
		}
	}
	if f.Actions == nil {
		f.Actions = []guard.Action{}
	}
	key, err := json.Marshal([]any{f.Category, f.Title, f.Detail, f.Actions})
	if err != nil {
		s.fail(err)
		return
	}
	sum := sha256.Sum256(key)
	f.ID = hex.EncodeToString(sum[:8])
	if !s.seen[f.ID] {
		s.seen[f.ID] = true
		s.rep.Findings = append(s.rep.Findings, f)
	}
}

// addFamily adds a finding that matches a rule.
func (s *scanner) addFamily(fam *rules.Family, f Finding) {
	f.Family, f.Level = fam.Name, Check
	if fam.Verified {
		f.Level = Detected
	} else {
		f.Advice = strings.TrimSpace("Correspond à : " + fam.Name + ". " + f.Advice)
	}
	s.add(f)
}

var urlHost = regexp.MustCompile(`(?i)\b(?:https?|wss?)://([^/\s"'\\:;,?#]+)`)

func hasDomain(host string, domains []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range domains {
		if d = strings.ToLower(d); host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// familyOf finds the rule whose domain or folder appears in a text.
func (s *scanner) familyOf(text string) *rules.Family {
	lower := strings.ToLower(s.expand(text))
	hosts := urlHost.FindAllStringSubmatch(text, -1)
	for i := range s.rules.Families {
		f := &s.rules.Families[i]
		for _, h := range hosts {
			if hasDomain(h[1], f.Domains) {
				return f
			}
		}
		for _, p := range f.Paths {
			for _, full := range s.sys.Env.Expand(p) {
				if strings.Contains(lower, strings.ToLower(full)+`\`) {
					return f
				}
			}
		}
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, e := range list {
		if strings.EqualFold(e, v) {
			return true
		}
	}
	return false
}

// views returns the registry views where a path can differ.
func views(path string) []int {
	u := strings.ToUpper(path)
	if !strings.HasPrefix(u, `HKLM\SOFTWARE\`) || strings.HasPrefix(u, `HKLM\SOFTWARE\POLICIES\`) ||
		strings.HasPrefix(u, `HKLM\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\POLICIES\`) {
		return []int{64}
	}
	return []int{64, 32}
}

func (s *scanner) knownItems() {
	for i := range s.rules.Families {
		fam := &s.rules.Families[i]
		for _, p := range fam.Paths {
			for _, full := range s.sys.Env.Expand(p) {
				if _, err := s.sys.FS.Stat(full); s.fail(err) {
					continue
				}
				s.addFamily(fam, Finding{Category: "Dossiers", Title: "Dossier de " + fam.Name, Detail: full,
					Actions: []guard.Action{{Kind: guard.Move, Path: full}}})
			}
		}
		for _, p := range fam.Registry {
			for _, v := range views(p) {
				k := sysapi.Key{Path: p, View: v}
				if _, err := s.sys.Reg.Values(k); s.fail(err) {
					continue
				}
				s.addFamily(fam, Finding{Category: "Registre", Title: "Clé de " + fam.Name, Detail: k.String(),
					Actions: []guard.Action{{Kind: guard.RegKeyDelete, Key: k}}})
			}
		}
	}
}

func (s *scanner) programs() {
	for _, root := range []string{"HKLM", "HKCU"} {
		path := root + `\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
		for _, v := range views(path) {
			k := sysapi.Key{Path: path, View: v}
			subs, err := s.sys.Reg.SubKeys(k)
			if s.fail(err) {
				continue
			}
			for _, sub := range subs {
				name, err := s.sys.Reg.GetValue(k.Sub(sub), "DisplayName")
				if s.fail(err) {
					continue
				}
				for i := range s.rules.Families {
					if fam := &s.rules.Families[i]; contains(fam.Programs, strings.TrimSpace(name.Text())) {
						s.addFamily(fam, Finding{Category: "Programmes", Title: "Programme installé : " + name.Text(), Detail: k.Sub(sub).String(),
							Advice: "À désinstaller depuis Paramètres > Applications."})
					}
				}
			}
		}
	}
}

// judge adds something that Windows starts when a rule matches it, when why
// gives a reason to look at it, or when the antivirus knows its program.
func (s *scanner) judge(f Finding, fam *rules.Family, cmd, why string) {
	if fam != nil {
		s.addFamily(fam, f)
		return
	}
	if s.antivirusReady() {
		paths, complete := programPaths(cmd)
		if !complete {
			why = strings.TrimSpace("La ligne de commande est anormalement longue et n'a été vérifiée qu'en partie. " + why)
		}
		// One error per command line, which can have many candidates.
		var failed error
		others := 0
		for _, p := range paths {
			threat, err := s.threat(p)
			if threat == "" && strings.Contains(p, "%") && !strings.HasPrefix(p, "%") {
				// Windows does not replace variables everywhere: a folder can
				// really be named "%TEMP%".
				t, e := s.ask(p, true)
				threat, err = t, errors.Join(err, e)
			}
			if threat != "" {
				why = strings.TrimSpace("Microsoft Defender y voit " + threat + ". " + why)
				break
			}
			if failed == nil {
				failed = err
			} else if err != nil {
				others++
			}
		}
		if failed != nil {
			failed = fmt.Errorf("%s : %w", f.Title, failed)
			if others > 0 {
				failed = fmt.Errorf("%w (et %d autres chemins possibles de cette ligne de commande)", failed, others)
			}
			s.fail(failed)
		}
	}
	if why != "" {
		f.Level, f.Advice = Check, why
		s.add(f)
	}
}

var (
	rePathStart = regexp.MustCompile(`(?i)(?:\\\\\?\\)?(?:\b[a-z]:|%[^%"\\]+%)\\`)
	reExtension = regexp.MustCompile(`(?i)\.(?:exe|dll|com|scr|pif|bat|cmd|vbs|vbe|js|jse|wsf|ps1|hta|msi)\b`)
)

// Limits of programPaths. Windows does not accept longer command lines, and an
// ordinary one gives a few dozen paths.
const (
	maxCommand = 32768
	maxPaths   = 2000
)

// programPaths returns every path that a command line may start or load. A path
// with spaces is ambiguous, Windows starts a program whatever its extension, and
// a folder can be named x.com. So it gives all the candidates: those that do
// not exist are ignored later. complete is false when a limit was reached.
func programPaths(cmd string) (out []string, complete bool) {
	complete = len(cmd) <= maxCommand
	if !complete {
		cmd = cmd[:maxCommand]
	}
	cmd = strings.ReplaceAll(cmd, "/", `\`)
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if key := winpath.LowerASCII(p); p != "" && !seen[key] {
			seen[key] = true
			out = append(out, p)
		}
	}
	for _, at := range rePathStart.FindAllStringIndex(cmd, -1) {
		text, prefix := cmd[at[0]:], at[1]-at[0]
		if n := strings.IndexAny(text[prefix:], `"<>|?*:`); n >= 0 {
			text = text[:prefix+n]
		}
		ends := []int{len(text)}
		for _, x := range reExtension.FindAllStringIndex(text, -1) {
			ends = append(ends, x[1])
		}
		for n := prefix; n < len(text); n++ {
			// After a blank, the path would be the same as the one before.
			if strings.IndexByte(" \t,;=&()'", text[n]) >= 0 && text[n-1] != ' ' && text[n-1] != '\t' {
				ends = append(ends, n)
			}
		}
		for _, n := range ends {
			if len(out) >= maxPaths {
				return out, false
			}
			add(text[:n])
			if winpath.Ext(text[:n]) == "" {
				add(text[:n] + ".exe") // as Windows does
			}
		}
	}
	return out, complete
}

// system reports whether path is directly in a folder where only Windows and
// administrators can write. Subfolders do not count: some are open to all. A
// path that is not in its simplest form, or that holds a variable, does not
// count either.
func (s *scanner) system(path string) bool {
	dir := winpath.Dir(path)
	return path == winpath.Clean(path) && !strings.Contains(path, "%") &&
		(winpath.Same(dir, winpath.Join(s.sys.Env.Windows, "System32")) || winpath.Same(dir, winpath.Join(s.sys.Env.Windows, "SysWOW64")))
}

// antivirusTime limits what the antivirus adds to a scan. The search of the
// data folders has as much again.
const antivirusTime = 5 * time.Minute

func (s *scanner) closeAntivirus(why string) {
	s.avClosed = true
	s.rep.Warnings = append(s.rep.Warnings, "Vérification par Microsoft Defender "+why)
}

// antivirusReady reports whether the antivirus can still be asked. It tells
// the user the first time that it cannot.
func (s *scanner) antivirusReady() bool {
	switch {
	case s.avClosed:
	case s.sys.Antivirus == nil:
		s.closeAntivirus("non disponible.")
	case s.avStop.IsZero():
		s.avStop = time.Now().Add(antivirusTime)
	case !s.avLate && time.Now().After(s.avStop):
		s.avLate = true
		s.rep.Warnings = append(s.rep.Warnings, fmt.Sprintf("Vérification par Microsoft Defender incomplète : après %d minutes, à l'étape « %s », les fichiers restants n'ont pas été vérifiés.",
			int(antivirusTime.Minutes()), s.now.Steps[s.now.Step]))
	}
	return !s.avClosed && !s.avLate
}

// answer is what the antivirus said about a file, or why it could not.
type answer struct {
	threat string
	err    error
}

// listed reports whether the folder of path still holds it, or may do so.
func (s *scanner) listed(path string) bool {
	entries, err := s.sys.FS.ReadDir(winpath.Dir(path))
	if err != nil {
		return !errors.Is(err, sysapi.ErrNotExist)
	}
	base := winpath.LowerASCII(winpath.Base(path))
	return slices.ContainsFunc(entries, func(e sysapi.Entry) bool { return winpath.LowerASCII(winpath.Clean(e.Name)) == base })
}

// threat asks the antivirus about a file. It reports an antivirus that does not
// work, and returns an error for a file that could not be checked.
func (s *scanner) threat(path string) (string, error) { return s.ask(path, false) }

// ask is threat, for a path that is literal or not. See sysapi.System.
func (s *scanner) ask(path string, literal bool) (string, error) {
	key := winpath.LowerASCII(path)
	if literal && strings.Contains(path, "%") {
		key = "=" + key // the same text can name another file
	}
	if a, ok := s.threats[key]; ok || s.system(path) || !s.antivirusReady() {
		return a.threat, a.err
	}
	s.tell("Microsoft Defender vérifie " + winpath.Base(path))
	t, err := s.sys.Antivirus(path, literal)
	if err == nil {
		s.threats[key] = answer{threat: t}
		return t, nil
	}
	if errors.Is(err, sysapi.ErrNotExist) {
		if !literal || !s.listed(path) {
			return "", nil // not kept: a literal path asks for more
		}
		err = errors.New("nom inhabituel, fichier introuvable") // it is there: do not call it clean
	}
	// One file must not be able to stop the checks of the others: see whether
	// the antivirus still answers about a program of Windows.
	if !s.avProbed {
		if _, e := s.sys.Antivirus(winpath.Join(s.sys.Env.Windows, "explorer.exe"), true); e != nil && !errors.Is(e, sysapi.ErrNotExist) {
			s.closeAntivirus("impossible, par exemple parce qu'un autre antivirus le remplace. " + e.Error())
			return "", nil
		}
		s.avProbed = true
	}
	err = fmt.Errorf("non vérifié par Microsoft Defender : %s : %w", path, err)
	s.threats[key] = answer{err: err}
	return "", err
}

func (s *scanner) services() {
	list, err := s.sys.Services.List()
	if s.fail(err) {
		return
	}
	for i, sv := range list {
		s.part(i, len(list))
		if sv.Start == sysapi.StartDisabled {
			continue
		}
		fam := s.familyOf(sv.Binary)
		for i := range s.rules.Families {
			if contains(s.rules.Families[i].Services, sv.Name) {
				fam = &s.rules.Families[i]
			}
		}
		f := Finding{Category: "Services", Title: "Service " + sv.Name, Detail: sv.Display + " : " + sv.Binary,
			Actions: []guard.Action{{Kind: guard.ServiceDisable, Name: sv.Name}}}
		why := ""
		if s.inTemp(sv.Binary) {
			why = "Ce service s'exécute depuis un dossier temporaire."
		}
		s.judge(f, fam, sv.Binary+`" "`+sv.Command, why) // a quote ends a path
	}
}

const hiddenRun = `Policies\Explorer\Run`

func (s *scanner) startup() {
	for _, root := range []string{"HKLM", "HKCU"} {
		for _, name := range []string{"Run", "RunOnce", hiddenRun} {
			path := root + `\SOFTWARE\Microsoft\Windows\CurrentVersion\` + name
			for _, view := range views(path) {
				k := sysapi.Key{Path: path, View: view}
				vals, err := s.sys.Reg.Values(k)
				if s.fail(err) {
					continue
				}
				for _, v := range vals {
					cmd := v.Text()
					fam := s.familyOf(cmd)
					for i := range s.rules.Families {
						if contains(s.rules.Families[i].Run, v.Name) {
							fam = &s.rules.Families[i]
						}
					}
					f := Finding{Category: "Démarrage", Title: "Lancé au démarrage : " + v.Name, Detail: k.String() + " = " + cmd,
						Actions: []guard.Action{{Kind: guard.RegDelete, Key: k, ValueName: v.Name, Expect: &v}}}
					why := s.suspicious(cmd)
					if name == hiddenRun {
						why = strings.TrimSpace("Démarrage caché, que le Gestionnaire des tâches ne montre pas. Rare hors d'une entreprise. " + why)
					}
					s.judge(f, fam, cmd, why)
				}
			}
		}
	}
}

func (s *scanner) inTemp(cmd string) bool {
	lower := strings.ToLower(s.expand(cmd))
	for _, t := range []string{s.sys.Env.Temp, winpath.Join(s.sys.Env.LocalAppData, "Temp"), winpath.Join(s.sys.Env.Windows, "Temp")} {
		if t != "" && strings.Contains(lower, strings.ToLower(t)+`\`) {
			return true
		}
	}
	return false
}

var (
	reMshta      = regexp.MustCompile(`(?i)\bmshta(\.exe)?\b.*(https?:|javascript:|vbscript:)`)
	rePowerShell = regexp.MustCompile(`(?i)\b(powershell|pwsh)(\.exe)?\b.*(\s-e(nc|ncodedcommand|c)?\s|downloadstring|\biex\b|invoke-expression)`)
	reScript     = regexp.MustCompile(`(?i)\b[wc]script(\.exe)?\b.*\\(appdata|temp)\\`)
	reBrowserURL = regexp.MustCompile(`(?i)\b(chrome|msedge|firefox|brave|opera|iexplore|vivaldi|explorer|cmd)(\.exe)?\b.*\bhttps?://`)
)

// suspicious explains why a command line started by Windows deserves a look.
func (s *scanner) suspicious(cmd string) string {
	switch {
	case reMshta.MatchString(cmd):
		return "mshta exécute un script web."
	case rePowerShell.MatchString(cmd):
		return "PowerShell exécute du code masqué ou téléchargé."
	case reScript.MatchString(cmd):
		return "Un script est lancé depuis un dossier utilisateur."
	case reBrowserURL.MatchString(cmd):
		return "Une page web s'ouvre automatiquement."
	case s.inTemp(cmd):
		return "Le programme est lancé depuis un dossier temporaire."
	}
	return ""
}

func (s *scanner) tasks() {
	root := winpath.Join(s.sys.Env.Windows, `System32\Tasks`)
	s.walk(root, 8, func(path string) {
		rel, _ := winpath.Rel(root, path)
		if winpath.Within("Microsoft", rel) {
			return
		}
		b, err := s.sys.FS.ReadFile(path)
		if s.fail(err) {
			return
		}
		enabled, cmd, err := parseTask(b)
		if err != nil {
			s.fail(fmt.Errorf("tâche %s : %w", rel, err))
			return
		}
		if !enabled || cmd == "" {
			return
		}
		name := `\` + rel
		fam := s.familyOf(cmd)
		for i := range s.rules.Families {
			if contains(s.rules.Families[i].Tasks, name) {
				fam = &s.rules.Families[i]
			}
		}
		f := Finding{Category: "Tâches planifiées", Title: "Tâche " + name, Detail: cmd,
			Actions: []guard.Action{{Kind: guard.TaskDisable, Name: name}}}
		s.judge(f, fam, cmd, s.suspicious(cmd))
	})
}

func parseTask(b []byte) (enabled bool, cmd string, err error) {
	if bytes.HasPrefix(b, []byte{0xFF, 0xFE}) {
		b = b[2:]
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		b = []byte(string(utf16.Decode(u)))
	}
	var t struct {
		Settings struct {
			Enabled string `xml:"Enabled"`
		} `xml:"Settings"`
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Actions>Exec"`
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // already decoded
	if err := d.Decode(&t); err != nil {
		return false, "", err
	}
	var cmds []string
	for _, e := range t.Exec {
		cmds = append(cmds, strings.TrimSpace(e.Command+" "+e.Arguments))
	}
	return !strings.EqualFold(strings.TrimSpace(t.Settings.Enabled), "false"), strings.Join(cmds, " ; "), nil
}

// walk calls fn for each file below dir.
func (s *scanner) walk(dir string, depth int, fn func(path string)) {
	entries, err := s.sys.FS.ReadDir(dir)
	if s.fail(err) {
		return
	}
	for _, e := range entries {
		p := winpath.Join(dir, e.Name)
		if !e.Dir {
			fn(p)
		} else if depth > 0 {
			s.walk(p, depth-1, fn)
		}
	}
}

func (s *scanner) proxy() {
	k := sysapi.Key{Path: `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings`, View: 64}
	const advice = "Normal avec un proxy d'entreprise, un VPN, un antivirus ou un bloqueur de publicités. Sinon, à réparer."
	enable, err := s.sys.Reg.GetValue(k, "ProxyEnable")
	if !s.fail(err) && enable.Text() == "1" {
		detail := "ProxyEnable = 1"
		if server, err := s.sys.Reg.GetValue(k, "ProxyServer"); !s.fail(err) {
			detail = server.Text()
		}
		off := sysapi.DWORDValue("ProxyEnable", 0)
		s.report(Finding{Category: "Proxy", Title: "Proxy activé", Detail: detail, Advice: advice,
			Actions: []guard.Action{{Kind: guard.RegSet, Key: k, Set: &off, Expect: &enable}}}, detail)
	}
	if pac, err := s.sys.Reg.GetValue(k, "AutoConfigURL"); !s.fail(err) && pac.Text() != "" {
		s.report(Finding{Category: "Proxy", Title: "Script de configuration de proxy", Detail: pac.Text(), Advice: advice,
			Actions: []guard.Action{{Kind: guard.RegDelete, Key: k, ValueName: pac.Name, Expect: &pac}}}, pac.Text())
	}
}

// report adds a finding, as a rule match when text matches one.
func (s *scanner) report(f Finding, text string) {
	if fam := s.familyOf(text); fam != nil {
		s.addFamily(fam, f)
		return
	}
	f.Level = Check
	s.add(f)
}

// Sites whose blocking protects malware.
var securitySites = []string{
	"windowsupdate.com", "update.microsoft.com", "windowsupdate.microsoft.com", "wdcp.microsoft.com", "malwarebytes.com", "avast.com",
	"avg.com", "avira.com", "bitdefender.com", "eset.com", "kaspersky.com", "norton.com", "mcafee.com", "f-secure.com",
	"virustotal.com", "bleepingcomputer.com", "nicolascoolman.com", "nicolascoolman.eu",
}

func (s *scanner) hosts() {
	path := s.sys.Env.HostsFile()
	b, err := s.sys.FS.ReadFile(path)
	if s.fail(err) {
		return
	}
	for _, line := range bytes.Split(b, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		text, _, _ := strings.Cut(strings.TrimPrefix(string(line), "\ufeff"), "#")
		fields := strings.Fields(text)
		if len(fields) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		f := Finding{Category: "Fichier hosts", Level: Check, Detail: strings.Join(fields, " "),
			Actions: []guard.Action{{Kind: guard.LineRemove, Path: path, Line: line}}}
		if ip.IsLoopback() || ip.IsUnspecified() {
			for _, h := range fields[1:] {
				if hasDomain(h, securitySites) {
					f.Title, f.Advice = "Site de sécurité bloqué : "+h, "Un programme malveillant bloque souvent ces sites pour se protéger."
					s.add(f)
					break
				}
			}
		} else if !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast() {
			f.Title, f.Advice = "Site redirigé : "+fields[1], "Normal si vous avez ajouté cette ligne vous-même."
			s.add(f)
		}
	}
}

// Well-known public resolvers.
var knownDNS = map[string]bool{
	"1.1.1.1": true, "1.0.0.1": true, "8.8.8.8": true, "8.8.4.4": true, "9.9.9.9": true, "149.112.112.112": true,
	"208.67.222.222": true, "208.67.220.220": true, "94.140.14.14": true, "94.140.15.15": true,
}

func (s *scanner) dns() {
	root := sysapi.Key{Path: `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`, View: 64}
	subs, err := s.sys.Reg.SubKeys(root)
	if s.fail(err) {
		return
	}
	for _, sub := range subs {
		v, err := s.sys.Reg.GetValue(root.Sub(sub), "NameServer")
		if s.fail(err) {
			continue
		}
		for _, a := range strings.FieldsFunc(v.Text(), func(r rune) bool { return r == ',' || r == ' ' }) {
			ip, err := netip.ParseAddr(a)
			if err != nil || ip.IsPrivate() || ip.IsLoopback() || knownDNS[a] {
				continue
			}
			empty := sysapi.StringValue(v.Name, "")
			s.add(Finding{Category: "DNS", Level: Check, Title: "Serveur DNS imposé : " + v.Text(), Detail: "Carte réseau " + sub,
				Advice:  "Vérifiez qu'il s'agit du DNS de votre fournisseur ou de votre choix. La réparation revient au DNS automatique.",
				Actions: []guard.Action{{Kind: guard.RegSet, Key: root.Sub(sub), Set: &empty, Expect: &v}}})
			break
		}
	}
}

// Text renders the report for the user.
func (r *Report) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Analyse NetClair du %s, règles v%d\n", r.Date.Format("02/01/2006 15:04"), r.RulesVersion)
	for _, w := range r.Warnings {
		fmt.Fprintf(&b, "Attention : %s\n", w)
	}
	if len(r.Findings) == 0 {
		b.WriteString("\nAucun élément trouvé.\n")
	}
	for _, f := range r.Findings {
		level := "À VÉRIFIER"
		if f.Level == Detected {
			level = "DÉTECTÉ"
		}
		fmt.Fprintf(&b, "\n[%s] %s : %s (%s)\n    %s\n", level, f.Category, f.Title, f.ID, f.Detail)
		if f.Advice != "" {
			fmt.Fprintf(&b, "    %s\n", f.Advice)
		}
	}
	if len(r.Errors) > 0 {
		b.WriteString("\nZones non analysées :\n")
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "    %s\n", e)
		}
	}
	return b.String()
}
