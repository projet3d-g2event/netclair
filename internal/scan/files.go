package scan

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"netclair/internal/guard"
	"netclair/internal/winpath"
)

// downloads reports the programs of the Downloads folder that the antivirus
// knows.
func (s *scanner) downloads() {
	s.askAbout("Téléchargements", s.findPrograms(s.sys.Env.Downloads, 0, ""))
}

// maxDepth is how many folders below a data folder are searched: enough for
// Vendor\Application\Version, without the inside of every program.
const maxDepth = 3

// dataFolders reports the programs of the temporary and data folders that the
// antivirus knows. It runs last, with time of its own: these folders can be
// large.
func (s *scanner) dataFolders() {
	s.avStop, s.avLate = time.Time{}, false
	env := &s.sys.Env
	var all []found
	seen := map[string]bool{}
	for _, d := range []struct {
		path string
		skip string
	}{
		// Every folder that a program of the user can write to is searched,
		// whatever its name. Only administrators can write to that of NetClair,
		// which holds the quarantine.
		{env.Temp, ""}, {winpath.Join(env.Windows, "Temp"), ""},
		{env.LocalAppData, ""}, {env.AppData, ""}, {env.LocalLow, ""}, {env.ProgramData, winpath.Base(env.DataDir())},
	} {
		if d.path == "" || winpath.Within(d.path, env.Profile) { // a wrong TEMP variable
			continue
		}
		for _, f := range s.findPrograms(d.path, maxDepth, d.skip) {
			if key := winpath.LowerASCII(f.path); !seen[key] {
				seen[key] = true
				all = append(all, f)
			}
		}
	}
	s.askAbout("Fichiers", all)
}

type found struct {
	path string
	time time.Time
}

// findPrograms lists the programs of dir and of its subfolders down to depth.
// skip is a folder directly in dir to leave out. Links are not followed.
func (s *scanner) findPrograms(dir string, depth int, skip string) []found {
	if dir == "" {
		return nil
	}
	var out []found
	unreadable := 0
	var walk func(string, int)
	walk = func(p string, level int) {
		entries, err := s.sys.FS.ReadDir(p)
		if err != nil {
			if level == 0 {
				s.fail(err)
			} else {
				unreadable++
			}
			return
		}
		if level == 1 {
			s.tell("Recherche dans " + p)
		}
		for _, e := range entries {
			switch path := winpath.Join(p, e.Name); {
			case e.Link:
			case winpath.Base(path) != e.Name:
				// Windows opens another file under such a name, "a.exe." for
				// example.
				if e.Dir && level < depth || guard.IsProgram(path) {
					s.rep.Errors = append(s.rep.Errors, fmt.Sprintf("non vérifié, nom inhabituel : %q dans %s", e.Name, p))
				}
			case e.Dir:
				if level < depth && !(level == 0 && skip != "" && strings.EqualFold(e.Name, skip)) {
					walk(path, level+1)
				}
			case guard.IsProgram(e.Name):
				out = append(out, found{path, e.Time})
			}
		}
	}
	walk(dir, 0)
	if unreadable > 0 {
		s.rep.Errors = append(s.rep.Errors, fmt.Sprintf("%s : %d dossier(s) illisible(s)", dir, unreadable))
	}
	return out
}

// askAbout asks the antivirus about files, the newest first in case it lacks
// time.
func (s *scanner) askAbout(category string, files []found) {
	slices.SortStableFunc(files, func(a, b found) int { return b.time.Compare(a.time) })
	for i, f := range files {
		s.part(i, len(files))
		threat, err := s.ask(f.path, true)
		s.fail(err)
		if threat == "" {
			continue
		}
		block := guard.Action{Kind: guard.Block, Path: f.path}
		advice := "Microsoft Defender y voit " + threat + ". Ne l'ouvrez pas."
		if guard.Check(s.sys, block) == nil {
			advice += " NetClair peut le renommer pour qu'il ne s'ouvre plus. Vous pourrez ensuite le supprimer."
		}
		s.add(Finding{Category: category, Level: Check, Title: "Fichier signalé : " + winpath.Base(f.path), Detail: f.path,
			Advice: advice, Actions: []guard.Action{block}})
	}
}
