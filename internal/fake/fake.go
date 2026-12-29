// Package fake implements sysapi in memory, for the tests and the demo mode.
// It never touches the real machine.
package fake

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"netclair/internal/sysapi"
	"netclair/internal/winpath"
)

type node struct {
	path string
	dir  bool
	data []byte
}

type regKey struct {
	path   string
	view   int
	values map[string]sysapi.Value
}

// Machine is an in-memory Windows machine.
type Machine struct {
	mu       sync.Mutex
	files    map[string]*node
	keys     map[string]*regKey
	services map[string]*sysapi.Service
	// DisabledTasks lists the tasks that were disabled.
	DisabledTasks map[string]bool
	// Processes lists the running executables, in lower case.
	Processes map[string]bool
	// Links maps a path to the target of a junction placed there.
	Links map[string]string
	// Threats maps a file to what the antivirus sees in it.
	Threats map[string]string
	// NoAntivirus makes the antivirus fail, and AntivirusFails only on a file.
	NoAntivirus    bool
	AntivirusFails string
	// ProxyNotified counts the proxy notifications.
	ProxyNotified int
	// FailMove makes Move fail, to test error handling.
	FailMove bool
}

// New returns an empty machine with the usual folders.
func New() (*Machine, *sysapi.System) {
	m := &Machine{
		files: map[string]*node{}, keys: map[string]*regKey{},
		services: map[string]*sysapi.Service{}, DisabledTasks: map[string]bool{},
		Processes: map[string]bool{}, Links: map[string]string{}, Threats: map[string]string{},
	}
	user := `C:\Users\Demo`
	env := sysapi.Env{
		SystemDrive: "C:", Windows: `C:\Windows`,
		ProgramFiles: `C:\Program Files`, ProgramFilesX86: `C:\Program Files (x86)`,
		ProgramData: `C:\ProgramData`, Profile: user, Public: `C:\Users\Public`,
		AppData: user + `\AppData\Roaming`, LocalAppData: user + `\AppData\Local`,
		LocalLow: user + `\AppData\LocalLow`, Temp: user + `\AppData\Local\Temp`, Downloads: user + `\Downloads`,
		ShortcutDirs: []string{user + `\Desktop`},
	}
	for _, d := range []string{env.Windows, env.ProgramFiles, env.ProgramFilesX86, env.ProgramData, env.AppData, env.LocalAppData, env.LocalLow, env.Temp, user + `\Desktop`} {
		m.mkdir(d)
	}
	return m, &sysapi.System{
		Env: env, FS: fsys{m}, Reg: reg{m}, Services: svc{m}, Tasks: tasks{m},
		Running: func(exe ...string) []string {
			var out []string
			for _, e := range exe {
				if m.Processes[strings.ToLower(e)] {
					out = append(out, e)
				}
			}
			return out
		},
		Antivirus: func(p string, _ bool) (string, error) {
			if m.NoAntivirus || (m.AntivirusFails != "" && low(p) == low(m.AntivirusFails)) {
				return "", fmt.Errorf("antivirus absent (test)")
			}
			if _, err := (fsys{m}).Stat(p); err != nil {
				return "", err
			}
			return m.Threats[low(p)], nil
		},
		ProxyChanged: func() { m.ProxyNotified++ },
	}
}

func low(p string) string { return strings.ToLower(winpath.Clean(p)) }

func (m *Machine) mkdir(p string) {
	for p = winpath.Clean(p); p != ""; p = winpath.Dir(p) {
		if m.files[low(p)] == nil {
			m.files[low(p)] = &node{path: p, dir: true}
		}
	}
}

// AddFile creates a file and its parent folders.
func (m *Machine) AddFile(p, content string) {
	m.mkdir(winpath.Dir(p))
	m.files[low(p)] = &node{path: winpath.Clean(p), data: []byte(content)}
}

// AddService creates a service.
func (m *Machine) AddService(s sysapi.Service) { m.services[strings.ToLower(s.Name)] = &s }

// Service returns a service by name.
func (m *Machine) Service(name string) sysapi.Service { return *m.services[strings.ToLower(name)] }

type fsys struct{ m *Machine }

func (f fsys) get(p string) (*node, error) {
	if n := f.m.files[low(p)]; n != nil {
		return n, nil
	}
	return nil, fmt.Errorf("%s : %w", p, sysapi.ErrNotExist)
}

func (f fsys) Stat(p string) (sysapi.Entry, error) {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	n, err := f.get(p)
	if err != nil {
		return sysapi.Entry{}, err
	}
	return sysapi.Entry{Name: winpath.Base(n.path), Dir: n.dir}, nil
}

func (f fsys) ReadFile(p string) ([]byte, error) {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	n, err := f.get(p)
	if err != nil {
		return nil, err
	}
	if n.dir {
		return nil, fmt.Errorf("%s est un dossier", p)
	}
	return append([]byte(nil), n.data...), nil
}

func (f fsys) WriteFile(p string, data []byte) error {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	if _, err := f.get(winpath.Dir(p)); err != nil {
		return err
	}
	f.m.files[low(p)] = &node{path: winpath.Clean(p), data: append([]byte(nil), data...)}
	return nil
}

func (f fsys) Edit(p string, change func([]byte) ([]byte, error)) error {
	b, err := f.ReadFile(p)
	if err != nil {
		return err
	}
	if b, err = change(b); err != nil {
		return err
	}
	return f.WriteFile(p, b)
}

func (f fsys) ReadDir(p string) ([]sysapi.Entry, error) {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	if _, err := f.get(p); err != nil {
		return nil, err
	}
	var out []sysapi.Entry
	for _, n := range f.m.files {
		if rel, ok := winpath.Rel(p, n.path); ok && !strings.Contains(rel, `\`) {
			out = append(out, sysapi.Entry{Name: rel, Dir: n.dir})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (f fsys) Move(src, dst string) error {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	if f.m.FailMove {
		return fmt.Errorf("déplacement refusé (test)")
	}
	n, err := f.get(src)
	if err != nil {
		return err
	}
	if _, err := f.get(winpath.Dir(dst)); err != nil {
		return err
	}
	if d := f.m.files[low(dst)]; d != nil && (d.dir || n.dir) {
		return fmt.Errorf("%s existe déjà", dst)
	}
	moved := map[string]*node{}
	for k, c := range f.m.files {
		if winpath.Within(src, c.path) {
			rel, _ := winpath.Rel(src, c.path)
			delete(f.m.files, k)
			c.path = winpath.Join(dst, rel)
			moved[low(c.path)] = c
		}
	}
	for k, c := range moved {
		f.m.files[k] = c
	}
	return nil
}

func (f fsys) MkdirAll(p string) error {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	f.m.mkdir(p)
	return nil
}

func (f fsys) RealPath(p string) (string, error) {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	for from, to := range f.m.Links {
		if winpath.Within(from, p) {
			rel, _ := winpath.Rel(from, p)
			return winpath.Join(to, rel), nil
		}
	}
	n, err := f.get(p)
	if err != nil {
		return "", err
	}
	return n.path, nil
}

type reg struct{ m *Machine }

func regID(k sysapi.Key) string { return fmt.Sprintf("%d:%s", k.View, strings.ToLower(k.Path)) }

func (r reg) get(k sysapi.Key) (*regKey, error) {
	if e := r.m.keys[regID(k)]; e != nil {
		return e, nil
	}
	return nil, fmt.Errorf("%s : %w", k, sysapi.ErrNotExist)
}

func (r reg) SubKeys(k sysapi.Key) ([]string, error) {
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	if _, err := r.get(k); err != nil {
		return nil, err
	}
	var out []string
	for _, e := range r.m.keys {
		if rel, ok := winpath.Rel(k.Path, e.path); ok && e.view == k.View && !strings.Contains(rel, `\`) {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (r reg) Values(k sysapi.Key) ([]sysapi.Value, error) {
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	e, err := r.get(k)
	if err != nil {
		return nil, err
	}
	var out []sysapi.Value
	for _, v := range e.values {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (r reg) GetValue(k sysapi.Key, name string) (sysapi.Value, error) {
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	e, err := r.get(k)
	if err != nil {
		return sysapi.Value{}, err
	}
	v, ok := e.values[strings.ToLower(name)]
	if !ok {
		return v, fmt.Errorf("%s [%s] : %w", k, name, sysapi.ErrNotExist)
	}
	return v, nil
}

func (r reg) create(k sysapi.Key) *regKey {
	for p := k.Path; p != ""; p = winpath.Dir(p) {
		id := regID(sysapi.Key{Path: p, View: k.View})
		if r.m.keys[id] == nil {
			r.m.keys[id] = &regKey{path: p, view: k.View, values: map[string]sysapi.Value{}}
		}
	}
	return r.m.keys[regID(k)]
}

func (r reg) CreateKey(k sysapi.Key) error {
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	r.create(k)
	return nil
}

func (r reg) SetValue(k sysapi.Key, v sysapi.Value) error {
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	r.create(k).values[strings.ToLower(v.Name)] = v
	return nil
}

func (r reg) DeleteValue(k sysapi.Key, name string) error {
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	e, err := r.get(k)
	if err != nil {
		return err
	}
	if _, ok := e.values[strings.ToLower(name)]; !ok {
		return sysapi.ErrNotExist
	}
	delete(e.values, strings.ToLower(name))
	return nil
}

func (r reg) DeleteKey(k sysapi.Key) error {
	subs, err := r.SubKeys(k)
	if err != nil {
		return err
	}
	if len(subs) > 0 {
		return fmt.Errorf("%s a des sous-clés", k)
	}
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	delete(r.m.keys, regID(k))
	return nil
}

type svc struct{ m *Machine }

func (s svc) List() ([]sysapi.Service, error) {
	var out []sysapi.Service
	for _, e := range s.m.services {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s svc) SetStart(name string, start uint32) error {
	e := s.m.services[strings.ToLower(name)]
	if e == nil {
		return sysapi.ErrNotExist
	}
	e.Start = start
	return nil
}

func (s svc) Stop(name string) error {
	e := s.m.services[strings.ToLower(name)]
	if e == nil {
		return sysapi.ErrNotExist
	}
	e.Running = false
	return nil
}

type tasks struct{ m *Machine }

func (t tasks) SetEnabled(name string, on bool) error {
	t.m.DisabledTasks[strings.ToLower(name)] = !on
	return nil
}
