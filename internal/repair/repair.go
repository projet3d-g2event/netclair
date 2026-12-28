// Package repair applies the changes chosen by the user and can undo them.
//
// Each change is first written to a journal with what is needed to undo it, so
// that a crash never leaves a change that cannot be reverted.
package repair

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"netclair/internal/guard"
	"netclair/internal/lnk"
	"netclair/internal/scan"
	"netclair/internal/sysapi"
	"netclair/internal/winpath"
)

// State of a journal record.
type State string

const (
	Pending  State = "pending" // started; may or may not have been applied
	Done     State = "done"
	Failed   State = "failed" // nothing was changed
	Restored State = "restored"
)

// Tree is a saved registry key.
type Tree struct {
	Values []sysapi.Value   `json:"values,omitempty"`
	Subs   map[string]*Tree `json:"subs,omitempty"`
}

// Record is one change and how to undo it.
type Record struct {
	ID     int          `json:"id"`
	Title  string       `json:"title"`
	Action guard.Action `json:"action"`
	Text   string       `json:"text"`
	State  State        `json:"state"`
	Error  string       `json:"error,omitempty"`

	Old        *sysapi.Value `json:"old,omitempty"`  // previous registry value
	Tree       *Tree         `json:"tree,omitempty"` // previous registry key
	File       []byte        `json:"file,omitempty"` // previous shortcut
	Start      uint32        `json:"start,omitempty"`
	WasRunning bool          `json:"was_running,omitempty"`
}

// Session groups the changes of one repair.
type Session struct {
	ID      string    `json:"id"`
	Created time.Time `json:"created"`
	Records []*Record `json:"records"`
}

// Engine repairs and restores.
type Engine struct{ Sys *sysapi.System }

func (e *Engine) root() string { return winpath.Join(e.Sys.Env.DataDir(), "Quarantine") }

func (e *Engine) dir(s *Session) string { return winpath.Join(e.root(), s.ID) }

func (e *Engine) item(s *Session, r *Record) string {
	return winpath.Join(e.dir(s), fmt.Sprintf("%03d", r.ID))
}

func (e *Engine) save(s *Session) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := winpath.Join(e.dir(s), "journal.tmp")
	if err := e.Sys.FS.WriteFile(tmp, b); err != nil {
		return fmt.Errorf("journal : %w", err)
	}
	if err := e.Sys.FS.Move(tmp, winpath.Join(e.dir(s), "journal.json")); err != nil {
		return fmt.Errorf("journal : %w", err)
	}
	return nil
}

// Services and tasks go first: they can hold or recreate the rest.
var order = map[guard.Kind]int{guard.ServiceDisable: 0, guard.TaskDisable: 1, guard.RegDelete: 2, guard.RegSet: 2, guard.RegKeyDelete: 3}

func rank(k guard.Kind) int {
	if n, ok := order[k]; ok {
		return n
	}
	return 9
}

// Repair applies the actions of the findings. It returns an error, and changes
// nothing, when a browser concerned by the repair is running.
func (e *Engine) Repair(findings []scan.Finding) (*Session, error) {
	var browsers []string
	now := time.Now()
	s := &Session{ID: now.Format("20060102-150405"), Created: now}
	for _, f := range findings {
		browsers = append(browsers, f.Browsers...)
		for _, a := range f.Actions {
			s.Records = append(s.Records, &Record{Title: f.Title, Action: a, Text: a.String()})
		}
	}
	if len(s.Records) == 0 {
		return nil, errors.New("aucun élément réparable sélectionné")
	}
	if open := e.Sys.Running(browsers...); len(open) > 0 {
		sort.Strings(open)
		return nil, fmt.Errorf("fermez d'abord : %s", strings.Join(compact(open), ", "))
	}
	sort.SliceStable(s.Records, func(i, j int) bool { return rank(s.Records[i].Action.Kind) < rank(s.Records[j].Action.Kind) })
	for i, r := range s.Records {
		r.ID = i + 1
	}
	for n := 2; ; n++ {
		if _, err := e.Sys.FS.Stat(e.dir(s)); errors.Is(err, sysapi.ErrNotExist) {
			break
		} else if err != nil {
			return nil, err
		}
		s.ID = fmt.Sprintf("%s-%d", now.Format("20060102-150405"), n)
	}
	if err := e.Sys.FS.MkdirAll(e.dir(s)); err != nil {
		return nil, err
	}
	for _, r := range s.Records {
		if err := e.apply(s, r); err != nil {
			r.State, r.Error = Failed, err.Error()
		} else {
			r.State = Done
		}
		if err := e.save(s); err != nil {
			return s, err
		}
	}
	e.notify(s.Records)
	return s, nil
}

func compact(sorted []string) []string {
	var out []string
	for _, v := range sorted {
		if len(out) == 0 || out[len(out)-1] != v {
			out = append(out, v)
		}
	}
	return out
}

func (e *Engine) notify(rs []*Record) {
	for _, r := range rs {
		if strings.HasSuffix(strings.ToLower(r.Action.Key.Path), `\internet settings`) {
			e.Sys.ProxyChanged()
			return
		}
	}
}

func same(a, b *sysapi.Value) bool { return a.Type == b.Type && bytes.Equal(a.Data, b.Data) }

var errChanged = errors.New("modifié depuis l'analyse : relancez-la")

// apply saves the current state, then makes the change. After an error nothing
// is changed.
func (e *Engine) apply(s *Session, r *Record) error {
	a, sys := r.Action, e.Sys
	if err := guard.Check(sys, a); err != nil {
		return err
	}
	begin := func() error {
		r.State = Pending
		return e.save(s)
	}
	switch a.Kind {
	case guard.Move:
		if _, err := sys.FS.Stat(a.Path); err != nil {
			return err
		}
		if err := begin(); err != nil {
			return err
		}
		return sys.FS.Move(a.Path, e.item(s, r))

	case guard.RegDelete, guard.RegSet:
		name := a.ValueName
		if a.Kind == guard.RegSet {
			name = a.Set.Name
		}
		old, err := sys.Reg.GetValue(a.Key, name)
		if err != nil {
			return err
		}
		if a.Expect != nil && !same(&old, a.Expect) {
			return errChanged
		}
		r.Old = &old
		if err := begin(); err != nil {
			return err
		}
		if a.Kind == guard.RegSet {
			return sys.Reg.SetValue(a.Key, *a.Set)
		}
		return sys.Reg.DeleteValue(a.Key, name)

	case guard.RegKeyDelete:
		t, err := e.saveKey(a.Key)
		if err != nil {
			return err
		}
		r.Tree = t
		if err := begin(); err != nil {
			return err
		}
		if err := e.deleteKey(a.Key); err != nil {
			// Put back what was already deleted.
			return errors.Join(err, e.restoreKey(a.Key, t))
		}
		return nil

	case guard.LineRemove:
		b, err := sys.FS.ReadFile(a.Path)
		if err != nil {
			return err
		}
		out, found := removeLine(b, a.Line)
		if !found {
			return errChanged
		}
		if err := begin(); err != nil {
			return err
		}
		return e.rewrite(a.Path, b, out)

	case guard.LnkArgs:
		b, err := sys.FS.ReadFile(a.Path)
		if err != nil {
			return err
		}
		l, err := lnk.Parse(b)
		if err != nil {
			return err
		}
		out, err := l.WithArguments(a.Args)
		if err != nil {
			return err
		}
		r.File = b
		if err := begin(); err != nil {
			return err
		}
		return e.rewrite(a.Path, b, out)

	case guard.ServiceDisable:
		list, err := sys.Services.List()
		if err != nil {
			return err
		}
		for _, sv := range list {
			if strings.EqualFold(sv.Name, a.Name) {
				r.Start, r.WasRunning = sv.Start, sv.Running
			}
		}
		if err := begin(); err != nil {
			return err
		}
		if err := sys.Services.SetStart(a.Name, sysapi.StartDisabled); err != nil {
			return err
		}
		if r.WasRunning {
			if err := sys.Services.Stop(a.Name); err != nil {
				r.Error = "désactivé, mais encore actif jusqu'au redémarrage : " + err.Error()
			}
		}
		return nil

	case guard.TaskDisable:
		if err := begin(); err != nil {
			return err
		}
		return sys.Tasks.SetEnabled(a.Name, false)
	}
	return fmt.Errorf("action inconnue : %q", a.Kind)
}

// rewrite replaces a file and puts the old content back if the write fails.
func (e *Engine) rewrite(path string, old, new []byte) error {
	if err := e.Sys.FS.WriteFile(path, new); err != nil {
		return errors.Join(err, e.Sys.FS.WriteFile(path, old))
	}
	return nil
}

func removeLine(b, line []byte) ([]byte, bool) {
	var out [][]byte
	found := false
	for _, l := range bytes.Split(b, []byte("\n")) {
		if !found && bytes.Equal(bytes.TrimRight(l, "\r"), line) {
			found = true
			continue
		}
		out = append(out, l)
	}
	return bytes.Join(out, []byte("\n")), found
}

func addLine(b, line []byte) []byte {
	for _, l := range bytes.Split(b, []byte("\n")) {
		if bytes.Equal(bytes.TrimRight(l, "\r"), line) {
			return b
		}
	}
	if len(b) > 0 && !bytes.HasSuffix(b, []byte("\n")) {
		b = append(b, "\r\n"...)
	}
	return append(append(b, line...), "\r\n"...)
}

func (e *Engine) saveKey(k sysapi.Key) (*Tree, error) {
	vals, err := e.Sys.Reg.Values(k)
	if err != nil {
		return nil, err
	}
	subs, err := e.Sys.Reg.SubKeys(k)
	if err != nil {
		return nil, err
	}
	t := &Tree{Values: vals, Subs: map[string]*Tree{}}
	for _, name := range subs {
		if t.Subs[name], err = e.saveKey(k.Sub(name)); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (e *Engine) deleteKey(k sysapi.Key) error {
	subs, err := e.Sys.Reg.SubKeys(k)
	if err != nil {
		return err
	}
	for _, name := range subs {
		if err := e.deleteKey(k.Sub(name)); err != nil {
			return err
		}
	}
	return e.Sys.Reg.DeleteKey(k)
}

func (e *Engine) restoreKey(k sysapi.Key, t *Tree) error {
	if err := e.Sys.Reg.CreateKey(k); err != nil {
		return err
	}
	for _, v := range t.Values {
		if err := e.Sys.Reg.SetValue(k, v); err != nil {
			return err
		}
	}
	for name, sub := range t.Subs {
		if err := e.restoreKey(k.Sub(name), sub); err != nil {
			return err
		}
	}
	return nil
}

var sessionID = regexp.MustCompile(`^\d{8}-\d{6}(-\d+)?$`)

// Load reads a session.
func (e *Engine) Load(id string) (*Session, error) {
	if !sessionID.MatchString(id) {
		return nil, fmt.Errorf("session invalide : %q", id)
	}
	b, err := e.Sys.FS.ReadFile(winpath.Join(e.root(), id, "journal.json"))
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("journal %s : %w", id, err)
	}
	s.ID = id
	return &s, nil
}

// Sessions lists the sessions, newest first. Unreadable ones are reported in
// the error, next to the others.
func (e *Engine) Sessions() ([]*Session, error) {
	entries, err := e.Sys.FS.ReadDir(e.root())
	if errors.Is(err, sysapi.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Session
	var errs []error
	for _, d := range entries {
		if !d.Dir || !sessionID.MatchString(d.Name) {
			continue
		}
		s, err := e.Load(d.Name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, errors.Join(errs...)
}

// Restore undoes the given records of a session, or all of them when ids is
// empty.
func (e *Engine) Restore(id string, ids []int) (*Session, error) {
	s, err := e.Load(id)
	if err != nil {
		return nil, err
	}
	want := map[int]bool{}
	for _, n := range ids {
		want[n] = true
	}
	var errs []error
	var touched []*Record
	for i := len(s.Records) - 1; i >= 0; i-- {
		r := s.Records[i]
		if (len(ids) > 0 && !want[r.ID]) || (r.State != Done && r.State != Pending) {
			continue
		}
		if err := e.undo(s, r); err != nil {
			r.Error = "restauration : " + err.Error()
			errs = append(errs, fmt.Errorf("%s : %w", r.Title, err))
		} else {
			r.State, r.Error = Restored, ""
			touched = append(touched, r)
		}
		if err := e.save(s); err != nil {
			return s, errors.Join(append(errs, err)...)
		}
	}
	e.notify(touched)
	return s, errors.Join(errs...)
}

func (e *Engine) undo(s *Session, r *Record) error {
	a, sys := r.Action, e.Sys
	if err := guard.Static(sys, a); err != nil {
		return err
	}
	switch a.Kind {
	case guard.Move:
		src := e.item(s, r)
		if _, err := sys.FS.Stat(src); errors.Is(err, sysapi.ErrNotExist) && r.State == Pending {
			return nil // the move never happened
		} else if err != nil {
			return err
		}
		if _, err := sys.FS.Stat(a.Path); err == nil {
			return fmt.Errorf("%s existe déjà", a.Path)
		}
		if err := sys.FS.MkdirAll(winpath.Dir(a.Path)); err != nil {
			return err
		}
		if err := guard.NoLinks(sys, a); err != nil {
			return err
		}
		return sys.FS.Move(src, a.Path)

	case guard.RegDelete, guard.RegSet:
		if r.Old == nil {
			return errors.New("sauvegarde absente")
		}
		return sys.Reg.SetValue(a.Key, *r.Old)

	case guard.RegKeyDelete:
		if r.Tree == nil {
			return errors.New("sauvegarde absente")
		}
		return e.restoreKey(a.Key, r.Tree)

	case guard.LineRemove, guard.LnkArgs:
		if err := guard.NoLinks(sys, a); err != nil {
			return err
		}
		b, err := sys.FS.ReadFile(a.Path)
		if err != nil {
			return err
		}
		if a.Kind == guard.LnkArgs {
			if _, err := lnk.Parse(r.File); err != nil {
				return err
			}
			return e.rewrite(a.Path, b, r.File)
		}
		return e.rewrite(a.Path, b, addLine(append([]byte(nil), b...), a.Line))

	case guard.ServiceDisable:
		return sys.Services.SetStart(a.Name, r.Start)

	case guard.TaskDisable:
		return sys.Tasks.SetEnabled(a.Name, true)
	}
	return fmt.Errorf("action inconnue : %q", a.Kind)
}

// Text renders the session for the user.
func (s *Session) Text() string {
	labels := map[State]string{Pending: "INTERROMPU", Done: "RÉPARÉ", Failed: "ÉCHEC", Restored: "RESTAURÉ"}
	var b strings.Builder
	fmt.Fprintf(&b, "Réparation %s\n", s.ID)
	for _, r := range s.Records {
		fmt.Fprintf(&b, "[%s] %d. %s\n", labels[r.State], r.ID, r.Text)
		if r.Error != "" {
			fmt.Fprintf(&b, "    %s\n", r.Error)
		}
	}
	return b.String()
}
