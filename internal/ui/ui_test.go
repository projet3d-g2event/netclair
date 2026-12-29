package ui

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"netclair/internal/fake"
	"netclair/internal/scan"
	"netclair/internal/update"
)

const host = "127.0.0.1:1234"

func newApp(t *testing.T) *App {
	t.Helper()
	_, sys := fake.Demo()
	a := &App{Sys: sys, Updater: &update.Client{}, Version: "1.0.0", Demo: true}
	a.Load()
	return a
}

func call(t *testing.T, h http.Handler, method, path, body string, edit func(*http.Request)) (int, string) {
	t.Helper()
	r := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
	r.Header.Set("X-NetClair-Token", "secret")
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func TestAccess(t *testing.T) {
	h := newApp(t).handler(host, "secret")
	for name, c := range map[string]struct {
		edit func(*http.Request)
		want int
	}{
		"normal":          {nil, 200},
		"sans jeton":      {func(r *http.Request) { r.Header.Del("X-NetClair-Token") }, 403},
		"mauvais jeton":   {func(r *http.Request) { r.Header.Set("X-NetClair-Token", "x") }, 403},
		"autre site":      {func(r *http.Request) { r.Header.Set("Origin", "https://bad.example") }, 403},
		"DNS rebinding":   {func(r *http.Request) { r.Host = "bad.example" }, 403},
		"origine normale": {func(r *http.Request) { r.Header.Set("Origin", "http://"+host) }, 200},
	} {
		if code, _ := call(t, h, "GET", "/api/state", "", c.edit); code != c.want {
			t.Errorf("%s : %d, attendu %d", name, code, c.want)
		}
	}
}

func TestScanAndRepair(t *testing.T) {
	a := newApp(t)
	h := a.handler(host, "secret")
	if _, body := call(t, h, "POST", "/api/repair", `{"ids":["x"]}`, nil); !strings.Contains(body, "analyse") {
		t.Errorf("réparation sans analyse : %s", body)
	}
	_, body := call(t, h, "POST", "/api/scan", "", nil)
	var rep struct {
		Data struct {
			Findings []struct{ ID, Title string }
		}
	}
	if err := json.Unmarshal([]byte(body), &rep); err != nil || len(rep.Data.Findings) == 0 {
		t.Fatalf("analyse : %v %s", err, body)
	}
	if _, body := call(t, h, "POST", "/api/repair", `{"ids":["x"]}`, nil); !strings.Contains(body, "inconnu") {
		t.Errorf("élément inconnu accepté : %s", body)
	}
	if _, body := call(t, h, "POST", "/api/repair", `{"ids":["`+rep.Data.Findings[0].ID+`"]}`, nil); !strings.Contains(body, `"state":"done"`) {
		t.Errorf("réparation : %s", body)
	}
	if _, body := call(t, h, "GET", "/api/report", "", nil); !strings.Contains(body, "RÉPARÉ") {
		t.Errorf("rapport : %s", body)
	}
	if _, body := call(t, h, "POST", "/api/restore", `{"id":"`+a.last.ID+`"}`, nil); !strings.Contains(body, `"state":"restored"`) {
		t.Errorf("restauration : %s", body)
	}
	if _, body := call(t, h, "GET", "/api/report", "", nil); !strings.Contains(body, "RESTAURÉ") {
		t.Errorf("rapport après restauration : %s", body)
	}
}

// The window alone cannot change the machine.
func TestConfirm(t *testing.T) {
	a := newApp(t)
	a.Demo = false
	h := a.handler(host, "secret")
	f := a.Scan().Findings[0]
	fix := `{"ids":["` + f.ID + `"]}`
	if _, body := call(t, h, "POST", "/api/repair", fix, nil); !strings.Contains(body, "confirmation impossible") {
		t.Errorf("réparation sans confirmation possible : %s", body)
	}
	answer, asked := false, ""
	a.Confirm = func(text string) bool { asked = text; return answer }
	if _, body := call(t, h, "POST", "/api/repair", fix, nil); !strings.Contains(body, "Annulé") || a.last != nil {
		t.Errorf("réparation refusée : %s", body)
	}
	if !strings.Contains(asked, f.Title) || !strings.Contains(asked, f.Detail) {
		t.Errorf("question : %s", asked)
	}
	answer = true
	if _, body := call(t, h, "POST", "/api/repair", fix, nil); !strings.Contains(body, `"state":"done"`) {
		t.Fatalf("réparation acceptée : %s", body)
	}
	answer = false
	undo := `{"id":"` + a.last.ID + `"}`
	if _, body := call(t, h, "POST", "/api/restore", undo, nil); !strings.Contains(body, "Annulé") || !strings.Contains(asked, f.Title) {
		t.Errorf("restauration refusée : %s", body)
	}
	answer = true
	if _, body := call(t, h, "POST", "/api/restore", undo, nil); !strings.Contains(body, `"state":"restored"`) {
		t.Errorf("restauration acceptée : %s", body)
	}

	items := make([]string, 20)
	items[0] = "a\n• faux\u202e" + strings.Repeat("x", 500)
	if err := a.confirm("Question", items); err != nil || strings.Contains(asked, "\n• faux") || strings.Contains(asked, "\u202e") || !strings.Contains(asked, "8 autre(s)") || len(asked) > 1000 {
		t.Errorf("texte : %v %q", err, asked)
	}
}

// The whole automatic update: rules, then program, then restart.
func TestAutomaticUpdate(t *testing.T) {
	key, _ := mldsa.GenerateKey(update.Algorithm())
	files := map[string][]byte{
		"/rules.json": []byte(`{"schema":1,"version":7,"date":"2027-01-01","families":[]}`),
		"/app.exe":    []byte("v2"),
	}
	var m update.Manifest
	m.Rules.Version, m.Rules.File = 7, update.Describe("rules.json", files["/rules.json"])
	m.App.Version, m.App.Builds = "2.0.0", map[string]update.File{"windows-amd64": update.Describe("app.exe", files["/app.exe"])}
	files["/latest.json"], _ = update.Sign(key, m)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(files[r.URL.Path]) }))
	defer srv.Close()

	a := newApp(t)
	a.Updater = &update.Client{URL: srv.URL + "/latest.json", PublicKey: key.PublicKey(), AppVersion: "1.0.0", Platform: "windows-amd64", Dir: t.TempDir()}
	a.Load()
	a.Install = func(string, []byte) error { return errors.New("disque plein") }
	if restart, err := a.Update(context.Background()); restart || err == nil || a.Status().Busy {
		t.Errorf("échec d'installation : %v %v %+v", restart, err, a.Status())
	}
	if a.currentRules().Version != 7 {
		t.Error("les règles doivent rester à jour même si le programme ne l'est pas")
	}
	var installed string
	a.Install = func(v string, b []byte) error { installed = v + ":" + string(b); return nil }
	if restart, err := a.Update(context.Background()); !restart || err != nil || installed != "2.0.0:v2" {
		t.Errorf("mise à jour : %v %v %q", restart, err, installed)
	}

	// Rules in a future format: refused, but the program that reads them is
	// still installed. Otherwise old copies would be stuck for ever.
	files["/rules.json"] = []byte(`{"schema":2,"version":8,"families":[]}`)
	m.Rules.Version, m.Rules.File = 8, update.Describe("rules.json", files["/rules.json"])
	files["/latest.json"], _ = update.Sign(key, m)
	installed = ""
	if restart, err := a.Update(context.Background()); !restart || err != nil || installed != "2.0.0:v2" {
		t.Errorf("format futur : %v %v %q", restart, err, installed)
	}
	a.Updater.AppVersion = "2.0.0"
	if restart, err := a.Update(context.Background()); restart || err == nil || !a.Status().Error || a.currentRules().Version != 7 {
		t.Errorf("erreur de règles cachée : %v %v %+v", restart, err, a.Status())
	}
}

// The page can follow a scan while it runs.
func TestProgress(t *testing.T) {
	a := newApp(t)
	h := a.handler(host, "secret")
	if _, body := call(t, h, "GET", "/api/progress", "", nil); !strings.Contains(body, `"data":null`) {
		t.Errorf("avant l'analyse : %s", body)
	}
	during := ""
	a.Progress = func(p scan.Progress) {
		if p.Step == 3 {
			_, during = call(t, h, "GET", "/api/progress", "", nil)
		}
	}
	a.Scan()
	if !strings.Contains(during, `"step":3`) || !strings.Contains(during, "Services Windows") {
		t.Errorf("pendant l'analyse : %s", during)
	}
	if _, body := call(t, h, "GET", "/api/progress", "", nil); !strings.Contains(body, `"data":null`) {
		t.Errorf("après l'analyse : %s", body)
	}
}
