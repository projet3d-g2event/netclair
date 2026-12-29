// Package ui serves the interface, on this machine only, and holds what it
// shares with the command line.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"netclair/internal/repair"
	"netclair/internal/rules"
	"netclair/internal/scan"
	"netclair/internal/sysapi"
	"netclair/internal/update"
)

//go:embed index.html
var page string

// App is the program without its interface.
type App struct {
	Sys     *sysapi.System
	Updater *update.Client
	Version string
	Demo    bool
	// Install puts a new version in place and starts it. The program must then
	// exit.
	Install func(version string, content []byte) error
	// Quit ends the program after Install.
	Quit func()
	// Confirm asks the user before the interface changes the machine. The
	// window has no administrator rights, so another program of the user could
	// control it: its requests alone are not enough. Only the demo can do
	// without.
	Confirm func(text string) bool

	// Progress, if any, follows the scans.
	Progress func(scan.Progress)

	work sync.Mutex // one scan, repair or update at a time

	mu     sync.Mutex // protects the fields below
	rules  *rules.Set
	report *scan.Report
	last   *repair.Session
	status Status
	scan   *scan.Progress // nil when no scan runs
}

// Status describes the update state.
type Status struct {
	Enabled bool   `json:"enabled"`
	Busy    bool   `json:"busy"`
	Message string `json:"message"`
	Error   bool   `json:"error"`
}

// Load chooses the newest rules on this machine.
func (a *App) Load() {
	set, err := a.Updater.Rules()
	st := Status{Enabled: a.Updater.Enabled(), Message: "Mises à jour automatiques non configurées dans cette version."}
	if a.Demo {
		st.Message = "Mode démo : mises à jour désactivées."
	} else if st.Enabled {
		st.Message = "Pas encore vérifié."
	}
	if err != nil {
		st.Message, st.Error = err.Error(), true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rules, a.status = set, st
}

func (a *App) setStatus(busy bool, msg string, err error) {
	if err != nil {
		msg += " " + err.Error()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status.Busy, a.status.Message, a.status.Error = busy, msg, err != nil
}

// Status returns the update state.
func (a *App) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status
}

func (a *App) currentRules() *rules.Set {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.rules
}

// Update installs the newest rules and program. restart is true when a new
// version was started and this one must exit. After an error the program keeps
// working with what it has.
func (a *App) Update(ctx context.Context) (restart bool, err error) {
	if !a.Updater.Enabled() {
		return false, nil
	}
	a.work.Lock()
	defer a.work.Unlock()
	a.setStatus(true, "Recherche de mises à jour…", nil)
	m, raw, err := a.Updater.Fetch(ctx)
	if err != nil {
		a.setStatus(false, "Mise à jour impossible, règles locales utilisées.", err)
		return false, err
	}
	// Go on after an error: the new rules may need the new program.
	set, rulesErr := a.Updater.UpdateRules(ctx, m, raw, a.currentRules().Version)
	msg := "À jour."
	if set != nil {
		a.mu.Lock()
		a.rules, a.report = set, nil // the old results used the old rules
		a.mu.Unlock()
		msg = fmt.Sprintf("Règles mises à jour (v%d).", set.Version)
	}
	a.setStatus(true, "Recherche d'une nouvelle version…", nil)
	app, err := a.Updater.DownloadApp(ctx, m)
	if err == nil && app != nil {
		a.setStatus(true, "Installation de la version "+m.App.Version+"…", nil)
		if err = a.Install(m.App.Version, app); err == nil {
			a.setStatus(true, "Redémarrage…", nil)
			return true, nil
		}
	}
	if err != nil {
		err = errors.Join(err, rulesErr)
		a.setStatus(false, "Programme non mis à jour.", err)
		return false, err
	}
	if rulesErr != nil {
		a.setStatus(false, "Règles non mises à jour.", rulesErr)
		return false, rulesErr
	}
	a.setStatus(false, msg, nil)
	return false, nil
}

// Scan scans the machine and keeps the report.
func (a *App) Scan() *scan.Report {
	a.work.Lock()
	defer a.work.Unlock()
	rep := scan.RunWith(a.Sys, a.currentRules(), func(p scan.Progress) {
		a.mu.Lock()
		a.scan = &p
		a.mu.Unlock()
		if a.Progress != nil {
			a.Progress(p)
		}
	})
	a.mu.Lock()
	defer a.mu.Unlock()
	a.report, a.scan = rep, nil
	return rep
}

// confirm asks the user about a change that the window wants. With at most
// maxItems, the text also fits a small screen.
func (a *App) confirm(question string, items []string) error {
	if a.Confirm == nil {
		if a.Demo {
			return nil
		}
		return errors.New("confirmation impossible")
	}
	const maxItems, maxText = 12, 160
	var b strings.Builder
	b.WriteString(question + "\n")
	for i, item := range items {
		if i == maxItems {
			fmt.Fprintf(&b, "\n… et %d autre(s), non affiché(s) ici", len(items)-i)
			break
		}
		// Names come from the machine: they must not imitate other lines.
		r := []rune(strings.Map(func(c rune) rune {
			if unicode.IsPrint(c) {
				return c
			}
			return '?'
		}, item))
		if len(r) > maxText {
			r = append(r[:maxText], '…')
		}
		b.WriteString("\n• " + string(r))
	}
	if !a.Confirm(b.String()) {
		return errors.New("Annulé : rien n'a été modifié.")
	}
	return nil
}

// Repair applies findings of the last scan, given by ID. The caller has asked
// the user.
func (a *App) Repair(ids []string) (*repair.Session, error) { return a.repair(ids, false) }

func (a *App) repair(ids []string, ask bool) (*repair.Session, error) {
	a.work.Lock()
	defer a.work.Unlock()
	a.mu.Lock()
	rep := a.report
	a.mu.Unlock()
	if rep == nil {
		return nil, errors.New("lancez d'abord une analyse")
	}
	byID := map[string]scan.Finding{}
	for _, f := range rep.Findings {
		byID[f.ID] = f
	}
	var chosen []scan.Finding
	var items []string
	for _, id := range ids {
		f, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("élément inconnu : %s", id)
		}
		chosen = append(chosen, f)
		items = append(items, f.Title+" : "+f.Detail)
	}
	if ask {
		if err := a.confirm(fmt.Sprintf("Réparer %d élément(s) ? Vous pourrez annuler depuis l'onglet Quarantaine.", len(items)), items); err != nil {
			return nil, err
		}
	}
	s, err := a.engine().Repair(chosen)
	if s != nil {
		a.mu.Lock()
		a.last = s
		a.mu.Unlock()
	}
	return s, err
}

func (a *App) engine() *repair.Engine { return &repair.Engine{Sys: a.Sys} }

// Sessions lists the past repairs.
func (a *App) Sessions() ([]*repair.Session, error) { return a.engine().Sessions() }

// Restore undoes a repair. The caller has asked the user.
func (a *App) Restore(id string, records []int) (*repair.Session, error) {
	return a.restore(id, records, false)
}

func (a *App) restore(id string, records []int, ask bool) (*repair.Session, error) {
	a.work.Lock()
	defer a.work.Unlock()
	if ask {
		s, err := a.engine().Load(id)
		if err != nil {
			return nil, err
		}
		var items []string
		for _, r := range s.Records {
			if (len(records) == 0 || slices.Contains(records, r.ID)) && (r.State == repair.Done || r.State == repair.Pending) {
				items = append(items, r.Title+" : "+r.Text)
			}
		}
		if err := a.confirm(fmt.Sprintf("Restaurer %d élément(s) ? Ce que NetClair a neutralisé sera de nouveau actif.", len(items)), items); err != nil {
			return nil, err
		}
	}
	s, err := a.engine().Restore(id, records)
	a.mu.Lock()
	defer a.mu.Unlock()
	if s != nil && a.last != nil && a.last.ID == s.ID {
		a.last = s // keeps the report true
	}
	return s, err
}

func (a *App) reportText() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.report == nil {
		return "Aucune analyse pour le moment."
	}
	text := "NetClair " + a.Version + "\n" + a.report.Text()
	if a.last != nil {
		text += "\n" + a.last.Text()
	}
	return text
}

// Serve starts the interface and returns its address and a secret: other
// programs and web pages cannot use the interface without it. The page takes it
// from window.netclairToken, or from the fragment of its address.
func (a *App) Serve() (addr, token string, err error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", err
	}
	token = rand.Text()
	srv := &http.Server{Handler: a.handler(l.Addr().String(), token), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(l)
	return "http://" + l.Addr().String(), token, nil
}

func (a *App) handler(host, token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		nonce := rand.Text()
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'nonce-"+nonce+"'; script-src 'nonce-"+nonce+"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		fmt.Fprint(w, strings.ReplaceAll(page, "{{NONCE}}", nonce))
	})
	api := func(pattern string, fn func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-NetClair-Token")), []byte(token)) != 1 {
				http.Error(w, "accès refusé", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			v, err := fn(r)
			out := struct {
				Data  any    `json:"data"`
				Error string `json:"error,omitempty"`
			}{Data: v}
			if err != nil {
				out.Error = err.Error()
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(out)
		})
	}
	api("GET /api/state", func(*http.Request) (any, error) {
		set := a.currentRules()
		return map[string]any{"version": a.Version, "demo": a.Demo, "rules": set.Version, "rules_date": set.Date, "update": a.Status(), "confirms": a.Confirm != nil}, nil
	})
	api("POST /api/scan", func(*http.Request) (any, error) { return a.Scan(), nil })
	api("GET /api/progress", func(*http.Request) (any, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.scan, nil
	})
	api("POST /api/repair", func(r *http.Request) (any, error) {
		var q struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			return nil, err
		}
		return a.repair(q.IDs, true)
	})
	api("GET /api/sessions", func(*http.Request) (any, error) { return a.Sessions() })
	api("POST /api/restore", func(r *http.Request) (any, error) {
		var q struct {
			ID      string `json:"id"`
			Records []int  `json:"records"`
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			return nil, err
		}
		return a.restore(q.ID, q.Records, true)
	})
	api("GET /api/report", func(*http.Request) (any, error) { return a.reportText(), nil })
	api("POST /api/update", func(*http.Request) (any, error) {
		restart, err := a.Update(context.Background())
		if restart {
			time.AfterFunc(time.Second, a.Quit)
		}
		return a.Status(), err
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The Host check stops DNS rebinding.
		if o := r.Header.Get("Origin"); r.Host != host || (o != "" && o != "http://"+host) {
			http.Error(w, "accès refusé", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}
