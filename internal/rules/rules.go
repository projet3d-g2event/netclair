// Package rules loads the definitions of known unwanted programs.
package rules

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Schema is the newest rule format this program understands.
const Schema = 1

//go:embed default.json
var defaultJSON []byte

// malextJSON holds families generated from the MalExt Sentry list by
// "make extensions".
//
//go:embed malext.json
var malextJSON []byte

// Set is a versioned list of rules.
type Set struct {
	Schema   int      `json:"schema"`
	Version  int      `json:"version"`
	Date     string   `json:"date"`
	Families []Family `json:"families"`
}

// Family groups the traces left by one unwanted program. Matches are exact and
// ignore case.
type Family struct {
	Name string `json:"name"`
	// Verified is true when a source was read and confirms every trace. The
	// findings of other families are never selected by default.
	Verified   bool     `json:"verified"`
	Sources    []string `json:"sources"`
	Paths      []string `json:"paths,omitempty"`      // %ProgramFiles%\Name
	Registry   []string `json:"registry,omitempty"`   // HKLM\SOFTWARE\Name
	Services   []string `json:"services,omitempty"`   // service name
	Tasks      []string `json:"tasks,omitempty"`      // \Name
	Run        []string `json:"run,omitempty"`        // startup value name
	Domains    []string `json:"domains,omitempty"`    // and their subdomains
	Extensions []string `json:"extensions,omitempty"` // Chromium extension ID
	Programs   []string `json:"programs,omitempty"`   // name in installed programs
}

var extensionID = regexp.MustCompile(`^[a-p]{32}$`)

// Parse reads and validates a rule file.
func Parse(b []byte) (*Set, error) {
	var s Set
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("règles illisibles : %w", err)
	}
	if s.Schema < 1 || s.Schema > Schema {
		return nil, fmt.Errorf("format de règles %d non pris en charge", s.Schema)
	}
	if s.Version < 1 {
		return nil, fmt.Errorf("version de règles absente")
	}
	for _, f := range s.Families {
		bad := func(kind, v string) error { return fmt.Errorf("règle %q : %s invalide : %q", f.Name, kind, v) }
		if f.Name == "" || len(f.Sources) == 0 {
			return nil, fmt.Errorf("règle %q : nom et source obligatoires", f.Name)
		}
		for _, p := range f.Paths {
			if i := strings.LastIndex(p, `%\`); !strings.HasPrefix(p, "%") || i < 2 || len(p) < i+4 || strings.ContainsAny(p, "*?") || strings.Contains(p, "..") {
				return nil, bad("chemin", p)
			}
		}
		for _, k := range f.Registry {
			u := strings.ToUpper(k)
			if !strings.HasPrefix(u, `HKLM\`) && !strings.HasPrefix(u, `HKCU\`) {
				return nil, bad("clé", k)
			}
		}
		for _, d := range f.Domains {
			if !strings.Contains(strings.Trim(d, "."), ".") || strings.ContainsAny(d, "/: *") {
				return nil, bad("domaine", d)
			}
		}
		for _, t := range f.Tasks {
			if !strings.HasPrefix(t, `\`) {
				return nil, bad("tâche", t)
			}
		}
		for _, e := range f.Extensions {
			if !extensionID.MatchString(e) {
				return nil, bad("extension", e)
			}
		}
		for _, l := range [][]string{f.Services, f.Run, f.Programs} {
			for _, v := range l {
				if strings.TrimSpace(v) == "" {
					return nil, bad("nom", v)
				}
			}
		}
	}
	return &s, nil
}

// Default returns the rules built into the program.
func Default() *Set {
	s, err := Parse(defaultJSON)
	if err != nil {
		panic(err) // the tests check this file
	}
	var malext []Family
	if err := json.Unmarshal(malextJSON, &malext); err != nil {
		panic(err)
	}
	s.Families = append(s.Families, malext...)
	return s
}
