package scan

// Progress tells how far a scan is.
type Progress struct {
	Steps  []string `json:"steps"`
	Step   int      `json:"step"`   // index in Steps
	Done   float64  `json:"done"`   // part of the whole scan, from 0 to 1
	Detail string   `json:"detail"` // what takes time now, when known
	Found  int      `json:"found"`
}

type step struct {
	name string
	run  []func()
}

func (s *scanner) steps() []step {
	return []step{
		{"Adwares connus", []func(){s.knownItems}},
		{"Programmes installés", []func(){s.programs}},
		{"Services Windows", []func(){s.services}},
		{"Démarrage et tâches planifiées", []func(){s.startup, s.tasks, s.logon}},
		{"Registre", []func(){s.diverted, s.internetExplorer}},
		{"Réseau : proxy, hosts et DNS", []func(){s.proxy, s.hosts, s.dns}},
		{"Navigateurs", []func(){s.policies, s.externalExtensions, s.chromium, s.firefox}},
		{"Raccourcis", []func(){s.shortcuts}},
		{"Téléchargements", []func(){s.downloads}},
		{"Dossiers temporaires, AppData et ProgramData", []func(){s.dataFolders}},
	}
}

// runSteps does the whole scan.
func (s *scanner) runSteps() {
	steps := s.steps()
	for _, st := range steps {
		s.now.Steps = append(s.now.Steps, st.name)
	}
	for i, st := range steps {
		s.now.Step = i
		for j, f := range st.run {
			s.size = 1 / float64(len(steps)*len(st.run))
			s.start = float64(i)/float64(len(steps)) + float64(j)*s.size
			s.part(0, 1)
			f()
		}
	}
	s.start, s.size = 1, 0
	s.part(0, 1)
}

// part tells that n of total items of the current function are done.
func (s *scanner) part(n, total int) {
	s.now.Done = s.start + s.size*float64(n)/float64(total)
	s.tell("")
}

func (s *scanner) tell(detail string) {
	s.now.Detail, s.now.Found = detail, len(s.rep.Findings)
	if s.progress != nil {
		s.progress(s.now)
	}
}
