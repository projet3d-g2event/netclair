// Package guard defines the changes the program can make, and hard limits on
// them. The limits are compiled in: a wrong or hostile rule cannot widen them.
package guard

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"netclair/internal/sysapi"
	"netclair/internal/winpath"
)

// Kind is a type of change.
type Kind string

const (
	Move           Kind = "move"            // move Path to the quarantine
	Block          Kind = "block"           // rename the program Path, so that it cannot be opened
	RegDelete      Kind = "reg_delete"      // delete the value ValueName of Key
	RegSet         Kind = "reg_set"         // replace a value of Key with Set
	RegKeyDelete   Kind = "reg_key_delete"  // delete Key and its subkeys
	LineRemove     Kind = "line_remove"     // remove Line from the text file Path
	LnkArgs        Kind = "lnk_args"        // set the arguments of the shortcut Path
	ServiceDisable Kind = "service_disable" // disable the service Name
	TaskDisable    Kind = "task_disable"    // disable the scheduled task Name
)

// Action is one change.
type Action struct {
	Kind      Kind          `json:"kind"`
	Path      string        `json:"path,omitempty"`
	Key       sysapi.Key    `json:"key,omitzero"`
	ValueName string        `json:"value_name,omitempty"`
	Set       *sysapi.Value `json:"set,omitempty"`
	// Expect is the value seen by the scan. The change is refused if it is
	// different by the time of the repair.
	Expect *sysapi.Value `json:"expect,omitempty"`
	Line   []byte        `json:"line,omitempty"`
	Args   string        `json:"args,omitempty"`
	Name   string        `json:"name,omitempty"`
}

// String describes the action for the user.
func (a Action) String() string {
	switch a.Kind {
	case Move:
		return "Mettre en quarantaine " + a.Path
	case Block:
		return "Neutraliser, en le renommant sur place, " + a.Path
	case RegDelete:
		return fmt.Sprintf("Supprimer la valeur %s [%s]", a.Key, a.ValueName)
	case RegSet:
		return fmt.Sprintf("Remettre à « %s » la valeur %s [%s]", a.Set.Text(), a.Key, a.Set.Name)
	case RegKeyDelete:
		return "Supprimer la clé " + a.Key.String()
	case LineRemove:
		return fmt.Sprintf("Retirer de %s la ligne « %s »", a.Path, strings.TrimSpace(string(a.Line)))
	case LnkArgs:
		return "Nettoyer les arguments de " + a.Path
	case ServiceDisable:
		return "Arrêter et désactiver le service " + a.Name
	case TaskDisable:
		return "Désactiver la tâche " + a.Name
	}
	return string(a.Kind)
}

var errProtected = errors.New("élément protégé")

func protected(what string) error { return fmt.Errorf("%w : %s", errProtected, what) }

// Check applies every limit to a.
func Check(sys *sysapi.System, a Action) error {
	if err := Static(sys, a); err != nil {
		return err
	}
	return NoLinks(sys, a)
}

// Static applies the limits that depend only on names.
func Static(sys *sysapi.System, a Action) error {
	switch a.Kind {
	case Move:
		return checkMove(&sys.Env, a.Path)
	case Block:
		return checkBlock(&sys.Env, a.Path)
	case LineRemove:
		return checkEdit(&sys.Env, a.Path)
	case LnkArgs:
		return checkShortcut(&sys.Env, a.Path)
	case RegDelete:
		return checkValue(&sys.Env, a)
	case RegSet:
		if a.Set == nil {
			return errors.New("valeur absente")
		}
		return checkValue(&sys.Env, a)
	case RegKeyDelete:
		return checkKey(a.Key)
	case ServiceDisable:
		return checkService(sys, a.Name)
	case TaskDisable:
		if !strings.HasPrefix(a.Name, `\`) || strings.ContainsAny(a.Name, "\"/") || strings.Contains(a.Name, "..") || winpath.Within(`Microsoft`, winpath.Clean(a.Name)) {
			return protected(a.Name)
		}
		return nil
	}
	return fmt.Errorf("action inconnue : %q", a.Kind)
}

// NoLinks refuses a file reached through a junction or a symbolic link: it
// could lead an elevated process out of the allowed folders.
func NoLinks(sys *sysapi.System, a Action) error {
	p := winpath.Clean(a.Path)
	switch a.Kind {
	case Move, Block: // the item itself may be a link: only the link is moved
		p = winpath.Dir(p)
	case LineRemove, LnkArgs:
	default:
		return nil
	}
	real, err := sys.FS.RealPath(p)
	if err != nil {
		return err
	}
	if !winpath.Same(real, p) {
		return protected(a.Path + " passe par un lien vers " + real)
	}
	return nil
}

// NoLinksAbove refuses a destination whose parent folders, as far as they
// exist, go through a link. Call it before creating the missing ones.
func NoLinksAbove(sys *sysapi.System, path string) error {
	for p := winpath.Dir(path); p != ""; p = winpath.Dir(p) {
		real, err := sys.FS.RealPath(p)
		if errors.Is(err, sysapi.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !winpath.Same(real, p) {
			return protected(path + " passe par un lien vers " + real)
		}
		return nil
	}
	return protected(path)
}

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

var (
	// Folders that must stay in place, by first component below each root.
	keepDrive = set("windows", "windows.old", "users", "program files", "program files (x86)", "programdata",
		"recovery", "boot", "efi", "perflogs", "system volume information", "documents and settings", "msocache", "inetpub")
	keepPrograms = set("common files", "windowsapps", "modifiablewindowsapps", "internet explorer", "google", "mozilla firefox",
		"bravesoftware", "dotnet", "powershell", "windowspowershell", "msbuild", "reference assemblies")
	keepData = set("google", "mozilla", "bravesoftware", "chromium", "packages", "package cache", "programs", "temp",
		"netclair", "desktop", "documents", "start menu", "application data", "templates", "ssh", "connecteddevicesplatform", "opera software", "vivaldi")
	keepVendors = set("microsoft", "classes", "policies", "wow6432node", "clients", "registeredapplications", "google", "mozilla",
		"mozillaplugins", "bravesoftware", "chromium", "windows", "odbc", "openssh", "khronos", "intel", "amd", "nvidia corporation", "realtek", "netclair")

	extensionDir = regexp.MustCompile(`(?i)^(Google\\Chrome|Microsoft\\Edge|BraveSoftware\\Brave-Browser|Chromium|Vivaldi)(\\User Data)\\[^\\]+\\Extensions\\[a-p]{32}$`)
	firefoxPrefs = regexp.MustCompile(`(?i)^Mozilla\\Firefox\\Profiles\\[^\\]+\\(prefs|user)\.js$`)
)

func validPath(p string) error {
	if len(p) < 4 || p[1] != ':' || p[2] != '\\' || strings.ContainsAny(p[2:], ":*?\"<>|~%") {
		return protected("chemin refusé : " + p)
	}
	return nil
}

func checkMove(env *sysapi.Env, path string) error {
	p := winpath.Clean(path)
	if err := validPath(p); err != nil {
		return err
	}
	// Longest roots first: AppData is below the drive root.
	for _, r := range []struct {
		root string
		keep map[string]bool
	}{
		{env.LocalLow, keepData}, {env.LocalAppData, keepData}, {env.AppData, keepData},
		{env.ProgramData, keepData}, {env.ProgramFilesX86, keepPrograms}, {env.ProgramFiles, keepPrograms},
		{env.SystemDrive, keepDrive},
	} {
		if r.root == "" || !winpath.Within(r.root, p) {
			continue
		}
		rel, ok := winpath.Rel(r.root, p)
		if !ok {
			return protected(p)
		}
		if winpath.Equal(r.root, env.LocalAppData) && extensionDir.MatchString(rel) {
			return nil
		}
		first, _, _ := strings.Cut(strings.ToLower(rel), `\`)
		if r.keep[first] || strings.HasPrefix(first, "microsoft") || strings.HasPrefix(first, "windows") || strings.HasPrefix(first, "$") {
			return protected(p)
		}
		return nil
	}
	return protected(p)
}

var programExts = set(".exe", ".msi", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".jse", ".wsf", ".hta", ".ps1")

// IsProgram reports whether Windows runs a file with this name.
func IsProgram(name string) bool { return programExts[winpath.Ext(name)] }

// Kept reports whether first, a folder directly below AppData or ProgramData,
// belongs to Windows, to its applications or to NetClair.
func Kept(first string) bool {
	first = strings.ToLower(first)
	return first == "packages" || first == "package cache" || first == "netclair" ||
		strings.HasPrefix(first, "microsoft") || strings.HasPrefix(first, "windows")
}

// checkBlock allows the programs that are directly in the Downloads folder, or
// anywhere in the temporary and data folders. The user chooses some of these
// folders, so those of the system are refused first.
func checkBlock(env *sysapi.Env, path string) error {
	p := winpath.Clean(path)
	if err := validPath(p); err != nil {
		return err
	}
	if !IsProgram(p) {
		return protected(p)
	}
	if _, ok := winpath.Rel(winpath.Join(env.Windows, "Temp"), p); ok {
		return nil
	}
	for _, d := range []string{env.Windows, env.ProgramFiles, env.ProgramFilesX86} {
		if winpath.Within(d, p) {
			return protected(p)
		}
	}
	for _, d := range []string{env.LocalLow, env.LocalAppData, env.AppData, env.ProgramData} {
		if rel, ok := winpath.Rel(d, p); ok {
			if first, _, deeper := strings.Cut(rel, `\`); deeper && Kept(first) {
				return protected(p)
			}
			return nil
		}
	}
	if _, ok := winpath.Rel(env.Temp, p); ok && !winpath.Within(env.Temp, env.Profile) {
		return nil
	}
	if rel, ok := winpath.Rel(env.Downloads, p); ok && !strings.Contains(rel, `\`) {
		return nil
	}
	return protected(p)
}

func checkEdit(env *sysapi.Env, path string) error {
	p := winpath.Clean(path)
	if winpath.Equal(p, env.HostsFile()) {
		return nil
	}
	if rel, ok := winpath.Rel(env.AppData, p); ok && firefoxPrefs.MatchString(rel) {
		return nil
	}
	return protected(p)
}

func checkShortcut(env *sysapi.Env, path string) error {
	p := winpath.Clean(path)
	if err := validPath(p); err != nil {
		return err
	}
	if winpath.Ext(p) != ".lnk" {
		return protected(p)
	}
	for _, d := range env.ShortcutDirs {
		if _, ok := winpath.Rel(d, p); ok {
			return nil
		}
	}
	return protected(p)
}

// splitKey returns the hive and the path below SOFTWARE, both in lower case.
func splitKey(k sysapi.Key) (hive, rest string, err error) {
	parts := strings.SplitN(strings.ToLower(k.Path), `\`, 3)
	if (k.View != 64 && k.View != 32) || len(parts) < 3 || (parts[0] != "hklm" && parts[0] != "hkcu") ||
		strings.Contains(k.Path, `\\`) || strings.HasSuffix(k.Path, `\`) || strings.Contains(parts[2], "wow6432node") {
		return "", "", protected(k.Path)
	}
	return parts[0], parts[1] + `\` + parts[2], nil
}

const cv = `software\microsoft\windows\currentversion\`

// Keys whose direct subkeys may be deleted.
var keyParents = []string{
	cv + `uninstall`, cv + `explorer\browser helper objects`, `software\microsoft\tracing`, `software\microsoft\internet explorer\searchscopes`,
	`software\google\chrome\extensions`, `software\microsoft\edge\extensions`, `software\bravesoftware\brave\extensions`,
}

func checkKey(k sysapi.Key) error {
	_, p, err := splitKey(k)
	if err != nil {
		return err
	}
	for _, parent := range keyParents {
		if rel, ok := winpath.Rel(parent, p); ok && !strings.Contains(rel, `\`) {
			return nil
		}
	}
	rel, ok := winpath.Rel("software", p)
	if !ok {
		return protected(k.Path)
	}
	vendor, _, _ := strings.Cut(rel, `\`)
	if keepVendors[vendor] {
		return protected(k.Path)
	}
	return nil
}

// Keys whose values may all be changed.
var valueKeys = []string{
	cv + `run`, cv + `runonce`, cv + `policies\explorer\run`, cv + `internet settings`,
}

// Browser policies: the values of these keys and of their subkeys.
var policyKeys = []string{
	`software\policies\google\chrome`, `software\policies\microsoft\edge`, `software\policies\bravesoftware\brave`,
	`software\policies\chromium`, `software\policies\mozilla\firefox`,
}

const dnsKeys = `system\currentcontrolset\services\tcpip\parameters\interfaces`

const nt = `software\microsoft\windows nt\currentversion\`

// WinlogonDefaults returns the normal values of the Winlogon key. Windows does
// not open a session without them.
func WinlogonDefaults(env *sysapi.Env) map[string]string {
	return map[string]string{"Shell": "explorer.exe", "Userinit": winpath.Join(env.Windows, `system32\userinit.exe`) + ","}
}

// PageValues are the pages of Internet Explorer, in its Main key.
var PageValues = []string{"Start Page", "Secondary Start Pages", "Search Page", "Search Bar", "Default_Page_URL", "Default_Search_URL"}

var toolbarValue = regexp.MustCompile(`^\{[0-9A-Fa-f-]{36}\}$`)

// checkNamed allows changes to single values of sensitive keys. p is the path
// of the key in lower case.
func checkNamed(env *sysapi.Env, hive, p string, a Action) bool {
	name := a.ValueName
	if a.Kind == RegSet {
		name = a.Set.Name
	}
	is := func(names ...string) bool {
		for _, n := range names {
			if strings.EqualFold(n, name) {
				return true
			}
		}
		return false
	}
	// depth is the number of keys between root and p.
	depth := func(root string) int {
		rel, ok := winpath.Rel(root, p)
		if !ok {
			return 0
		}
		return strings.Count(rel, `\`) + 1
	}
	if a.Kind == RegSet {
		if a.Set.Type != sysapi.RegSZ {
			return false
		}
		switch p {
		case nt + `winlogon`: // only back to normal
			for n, normal := range WinlogonDefaults(env) {
				if hive == "hklm" && is(n) && a.Set.Text() == normal {
					return true
				}
			}
		case nt + `windows`:
			return a.Set.Text() == "" && (hive == "hklm" && is("AppInit_DLLs") || hive == "hkcu" && is("Load", "Run"))
		}
		return false
	}
	switch p {
	case nt + `winlogon`: // of the user: Windows then uses the one above
		return hive == "hkcu" && is("Shell")
	case `software\microsoft\internet explorer\main`:
		return is(PageValues...)
	case `software\microsoft\internet explorer\toolbar`:
		return toolbarValue.MatchString(name)
	}
	if n := depth(nt + `image file execution options`); n == 1 || n == 2 {
		return hive == "hklm" && is("Debugger")
	}
	return depth(nt+`silentprocessexit`) == 1 && hive == "hklm" && is("MonitorProcess")
}

func checkValue(env *sysapi.Env, a Action) error {
	k := a.Key
	hive, p, err := splitKey(k)
	if err != nil {
		return err
	}
	for _, v := range valueKeys {
		if p == v {
			return nil
		}
	}
	for _, v := range policyKeys {
		if winpath.Within(v, p) {
			return nil
		}
	}
	if checkNamed(env, hive, p, a) {
		return nil
	}
	if rel, ok := winpath.Rel(dnsKeys, p); ok && hive == "hklm" && !strings.Contains(rel, `\`) {
		return nil
	}
	return protected(k.Path)
}

func checkService(sys *sysapi.System, name string) error {
	list, err := sys.Services.List()
	if err != nil {
		return err
	}
	for _, s := range list {
		if strings.EqualFold(s.Name, name) {
			if err := validPath(winpath.Clean(s.Binary)); err != nil || winpath.Within(sys.Env.Windows, s.Binary) {
				return protected("service " + name)
			}
			return nil
		}
	}
	return fmt.Errorf("service %s : %w", name, sysapi.ErrNotExist)
}
