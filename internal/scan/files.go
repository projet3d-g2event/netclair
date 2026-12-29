package scan

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"netclair/internal/guard"
	"netclair/internal/sysapi"
	"netclair/internal/winpath"
)

// downloads reports the programs of the Downloads folder that the antivirus
// knows.
func (s *scanner) downloads() {
	s.askAbout("Téléchargements", s.findPrograms(s.sys.Env.Downloads, 0, nil))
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
		skip func(string) bool
	}{
		{env.Temp, nil}, {winpath.Join(env.Windows, "Temp"), nil},
		{env.LocalAppData, func(n string) bool { return guard.Kept(n) || strings.EqualFold(n, "Temp") }},
		{env.AppData, guard.Kept}, {env.LocalLow, guard.Kept}, {env.ProgramData, guard.Kept},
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
// skip tells which folders directly in dir to leave out. Links are not
// followed.
func (s *scanner) findPrograms(dir string, depth int, skip func(string) bool) []found {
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
			} else if !errors.Is(err, sysapi.ErrNotExist) { // deleted in the meantime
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
			case e.Dir:
				if level < depth && !(level == 0 && skip != nil && skip(e.Name)) {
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
		threat, err := s.threat(f.path)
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
