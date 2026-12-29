package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"netclair/internal/guard"
	"netclair/internal/lnk"
	"netclair/internal/rules"
	"netclair/internal/sysapi"
	"netclair/internal/winpath"
)

type browser struct {
	name     string
	exe      string
	userData string // below LocalAppData
	policy   string // below SOFTWARE\Policies
	external string // key of externally installed extensions, below SOFTWARE
}

var chromiumBrowsers = []browser{
	{"Chrome", "chrome.exe", `Google\Chrome\User Data`, `Google\Chrome`, `Google\Chrome\Extensions`},
	{"Edge", "msedge.exe", `Microsoft\Edge\User Data`, `Microsoft\Edge`, `Microsoft\Edge\Extensions`},
	{"Brave", "brave.exe", `BraveSoftware\Brave-Browser\User Data`, `BraveSoftware\Brave`, `BraveSoftware\Brave\Extensions`},
	{"Chromium", "chrome.exe", `Chromium\User Data`, `Chromium`, ""},
}

// Policy values that change the home page, search engine, proxy or extensions.
var policyValues = []string{
	"HomepageLocation", "NewTabPageLocation", "DefaultSearchProviderSearchURL", "DefaultSearchProviderSuggestURL",
	"ProxyMode", "ProxyServer", "ProxyPacUrl", "ProxySettings", "ExtensionSettings",
}

func (s *scanner) policies() {
	const advice = "Normal sur un PC géré par une entreprise ou une école. Sinon, souvent posé par un programme indésirable."
	for _, root := range []string{"HKLM", "HKCU"} {
		base := root + `\SOFTWARE\Policies\`
		for _, b := range chromiumBrowsers {
			k := sysapi.Key{Path: base + b.policy, View: 64}
			s.policyKey(b.name, k, policyValues, advice)
			s.policyKey(b.name, k.Sub("RestoreOnStartupURLs"), nil, advice)
			s.policyKey(b.name, k.Sub("ExtensionInstallForcelist"), nil, advice)
		}
		k := sysapi.Key{Path: base + `Mozilla\Firefox`, View: 64}
		s.policyKey("Firefox", k.Sub("Homepage"), []string{"URL"}, advice)
		s.policyKey("Firefox", k.Sub(`Extensions\Install`), nil, advice)
		s.policyKey("Firefox", k.Sub("Proxy"), nil, advice)
	}
}

// policyKey reports the given values of a key, or all of them when names is nil.
func (s *scanner) policyKey(browser string, k sysapi.Key, names []string, advice string) {
	vals, err := s.sys.Reg.Values(k)
	if s.fail(err) {
		return
	}
	for _, v := range vals {
		if names != nil && !contains(names, v.Name) {
			continue
		}
		f := Finding{Category: "Stratégies de navigateur", Title: browser + " : " + winpath.Base(k.Path) + " / " + v.Name,
			Detail: v.Text(), Advice: advice,
			Actions: []guard.Action{{Kind: guard.RegDelete, Key: k, ValueName: v.Name, Expect: &v}}}
		if id, _, _ := strings.Cut(v.Text(), ";"); extID.MatchString(id) {
			if fam := s.extensionFamily(id); fam != nil {
				s.addFamily(fam, f)
				continue
			}
		}
		s.report(f, v.Text())
	}
}

// acrobat is the extension that Adobe Acrobat adds to Chrome.
const acrobat = "efaidnbmnnnibpcajpcglclefindmkaj"

func (s *scanner) externalExtensions() {
	for _, root := range []string{"HKLM", "HKCU"} {
		for _, b := range chromiumBrowsers {
			if b.external == "" {
				continue
			}
			path := root + `\SOFTWARE\` + b.external
			for _, view := range views(path) {
				k := sysapi.Key{Path: path, View: view}
				ids, err := s.sys.Reg.SubKeys(k)
				if s.fail(err) {
					continue
				}
				for _, id := range ids {
					if _, err := s.sys.Reg.GetValue(k.Sub(id), "path"); id == acrobat && errors.Is(err, sysapi.ErrNotExist) {
						continue // comes from the store of the browser
					}
					f := Finding{Category: "Extensions", Title: b.name + " : extension ajoutée par un programme", Detail: k.Sub(id).String(),
						Advice:  "Certains logiciels légitimes ajoutent ainsi leur extension (antivirus, gestionnaire de mots de passe).",
						Actions: []guard.Action{{Kind: guard.RegKeyDelete, Key: k.Sub(id)}}}
					if fam := s.extensionFamily(id); fam != nil {
						s.addFamily(fam, f)
					} else {
						f.Level = Check
						s.add(f)
					}
				}
			}
		}
	}
}

var extID = regexp.MustCompile(`^[a-p]{32}$`)

func (s *scanner) extensionFamily(id string) *rules.Family {
	for i := range s.rules.Families {
		if contains(s.rules.Families[i].Extensions, id) {
			return &s.rules.Families[i]
		}
	}
	return nil
}

func (s *scanner) chromium() {
	for _, b := range chromiumBrowsers {
		root := winpath.Join(s.sys.Env.LocalAppData, b.userData)
		profiles, err := s.sys.FS.ReadDir(root)
		if s.fail(err) {
			continue
		}
		for _, p := range profiles {
			if p.Dir {
				s.chromiumExtensions(b, winpath.Join(root, p.Name))
				s.chromiumSettings(b, winpath.Join(root, p.Name))
			}
		}
	}
}

type manifest struct {
	Name          string `json:"name"`
	DefaultLocale string `json:"default_locale"`
	Overrides     struct {
		Homepage       string          `json:"homepage"`
		SearchProvider json.RawMessage `json:"search_provider"`
		StartupPages   []string        `json:"startup_pages"`
	} `json:"chrome_settings_overrides"`
}

func (s *scanner) chromiumExtensions(b browser, profile string) {
	dir := winpath.Join(profile, "Extensions")
	ids, err := s.sys.FS.ReadDir(dir)
	if s.fail(err) {
		return
	}
	for _, e := range ids {
		if !e.Dir || !extID.MatchString(e.Name) {
			continue
		}
		path := winpath.Join(dir, e.Name)
		m, ok := s.readManifest(path)
		if !ok {
			continue
		}
		o := m.Overrides
		f := Finding{Category: "Extensions", Title: fmt.Sprintf("%s : extension « %s »", b.name, m.Name), Detail: path, Browsers: []string{b.exe},
			Actions: []guard.Action{{Kind: guard.Move, Path: path}}}
		const sync = " Retirez-la aussi dans la page des extensions du navigateur : la synchronisation peut la réinstaller."
		urls := strings.Join(append(o.StartupPages, o.Homepage, string(o.SearchProvider)), " ")
		fam := s.extensionFamily(e.Name)
		if fam == nil || !fam.Verified {
			if byURL := s.familyOf(urls); byURL != nil && (fam == nil || byURL.Verified) {
				fam = byURL
			}
		}
		if fam != nil {
			f.Advice = strings.TrimSpace(sync)
			s.addFamily(fam, f)
		} else if o.Homepage != "" || len(o.StartupPages) > 0 || len(o.SearchProvider) > 0 {
			f.Level = Check
			f.Advice = "Elle remplace la page d'accueil ou le moteur de recherche. Normal pour un moteur que vous avez choisi." + sync
			s.add(f)
		}
	}
}

// readManifest reads the manifest of the newest version of an extension.
func (s *scanner) readManifest(path string) (m manifest, ok bool) {
	versions, err := s.sys.FS.ReadDir(path)
	if s.fail(err) {
		return m, false
	}
	for i := len(versions) - 1; i >= 0; i-- {
		dir := winpath.Join(path, versions[i].Name)
		b, err := s.sys.FS.ReadFile(winpath.Join(dir, "manifest.json"))
		if s.fail(err) {
			continue
		}
		if err := json.Unmarshal(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), &m); err != nil {
			s.fail(fmt.Errorf("%s : %w", dir, err))
			continue
		}
		if key, found := strings.CutPrefix(m.Name, "__MSG_"); found {
			m.Name = s.message(dir, m.DefaultLocale, strings.TrimSuffix(key, "__"), winpath.Base(path))
		}
		return m, true
	}
	return m, false
}

func (s *scanner) message(dir, locale, key, fallback string) string {
	b, err := s.sys.FS.ReadFile(winpath.Join(dir, "_locales", locale, "messages.json"))
	if err != nil {
		return fallback
	}
	var msgs map[string]struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(b, &msgs) != nil {
		return fallback
	}
	for k, v := range msgs {
		if strings.EqualFold(k, key) && v.Message != "" {
			return v.Message
		}
	}
	return fallback
}

// chromiumSettings only reports: these files are signed by the browser, which
// resets them when another program edits them.
func (s *scanner) chromiumSettings(b browser, profile string) {
	for _, name := range []string{"Preferences", "Secure Preferences"} {
		data, err := s.sys.FS.ReadFile(winpath.Join(profile, name))
		if s.fail(err) {
			continue
		}
		var p struct {
			Homepage string `json:"homepage"`
			Session  struct {
				StartupURLs []string `json:"startup_urls"`
			} `json:"session"`
			Search struct {
				Template struct {
					URL string `json:"url"`
				} `json:"template_url_data"`
			} `json:"default_search_provider_data"`
		}
		if err := json.Unmarshal(data, &p); err != nil {
			s.fail(fmt.Errorf("%s de %s : %w", name, b.name, err))
			continue
		}
		for _, u := range append(p.Session.StartupURLs, p.Homepage, p.Search.Template.URL) {
			if fam := s.familyOf(u); fam != nil {
				s.addFamily(fam, Finding{Category: "Réglages de navigateur", Title: b.name + " : page d'accueil ou recherche détournée",
					Detail: winpath.Base(profile) + " : " + u,
					Advice: "À corriger dans le navigateur : Paramètres > Réinitialiser les paramètres."})
			}
		}
	}
}

var userPref = regexp.MustCompile(`^\s*user_pref\("([^"]+)",\s*(.*)\);\s*$`)

func (s *scanner) firefox() {
	root := winpath.Join(s.sys.Env.AppData, `Mozilla\Firefox\Profiles`)
	profiles, err := s.sys.FS.ReadDir(root)
	if s.fail(err) {
		return
	}
	for _, p := range profiles {
		for _, name := range []string{"prefs.js", "user.js"} {
			path := winpath.Join(root, p.Name, name)
			b, err := s.sys.FS.ReadFile(path)
			if s.fail(err) {
				continue
			}
			for _, line := range bytes.Split(b, []byte("\n")) {
				line = bytes.TrimRight(line, "\r")
				if m := userPref.FindSubmatch(line); m != nil {
					s.firefoxPref(path, line, string(m[1]), strings.Trim(string(m[2]), `"`))
				}
			}
		}
	}
}

func (s *scanner) firefoxPref(path string, line []byte, name, value string) {
	f := Finding{Category: "Réglages de navigateur", Title: "Firefox : " + name, Detail: winpath.Base(path) + " : " + value,
		Browsers: []string{"firefox.exe"}, Actions: []guard.Action{{Kind: guard.LineRemove, Path: path, Line: line}}}
	switch name {
	case "browser.startup.homepage", "browser.newtab.url", "keyword.URL", "browser.search.defaulturl":
		if fam := s.familyOf(value); fam != nil {
			s.addFamily(fam, f)
		} else if winpath.Base(path) == "user.js" {
			f.Level, f.Advice = Check, "user.js impose ce réglage à chaque démarrage. Normal si vous avez créé ce fichier."
			s.add(f)
		}
	case "network.proxy.type":
		if value == "1" || value == "2" {
			f.Level, f.Advice = Check, "Firefox utilise un proxy. Normal si vous l'avez configuré."
			s.add(f)
		}
	}
}

var browserExes = map[string]string{
	"chrome.exe": "Chrome", "msedge.exe": "Edge", "brave.exe": "Brave", "firefox.exe": "Firefox",
	"opera.exe": "Opera", "launcher.exe": "Opera", "vivaldi.exe": "Vivaldi", "iexplore.exe": "Internet Explorer",
}

func (s *scanner) shortcuts() {
	for _, dir := range s.sys.Env.ShortcutDirs {
		s.walk(dir, 6, func(path string) {
			if winpath.Ext(path) != ".lnk" {
				return
			}
			b, err := s.sys.FS.ReadFile(path)
			if s.fail(err) {
				return
			}
			l, err := lnk.Parse(b)
			if err != nil {
				s.fail(fmt.Errorf("%s : %w", path, err))
				return
			}
			name := browserExes[strings.ToLower(winpath.Base(l.Target))]
			if name == "" {
				return
			}
			kept, removed := cleanArgs(l.Arguments)
			if len(removed) == 0 {
				return
			}
			s.report(Finding{Category: "Raccourcis", Title: "Raccourci " + name + " modifié", Detail: path + " : " + strings.Join(removed, " "),
				Advice:  "Normal si vous avez créé ce raccourci pour ouvrir ce site.",
				Actions: []guard.Action{{Kind: guard.LnkArgs, Path: path, Args: kept}}}, l.Arguments)
		})
	}
}

var (
	argToken = regexp.MustCompile(`(?:[^\s"]|"[^"]*"?)+`)
	badArg   = regexp.MustCompile(`(?i)^(https?://|www\.|--?(load-extension|proxy-server|proxy-pac-url|homepage)\b)`)
)

// cleanArgs separates injected addresses and options from the others. Web apps
// (--app=https://…) are left alone.
func cleanArgs(args string) (kept string, removed []string) {
	var keep []string
	for _, t := range argToken.FindAllString(args, -1) {
		if badArg.MatchString(strings.ReplaceAll(t, `"`, "")) {
			removed = append(removed, t)
			// "-url X" and "-new-tab X" are meaningless without X.
			if n := len(keep); n > 0 && contains([]string{"-url", "--url", "-new-tab", "-new-window"}, keep[n-1]) {
				keep = keep[:n-1]
			}
			continue
		}
		keep = append(keep, t)
	}
	return strings.Join(keep, " "), removed
}
