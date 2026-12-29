// NetClair finds and removes adware, unwanted programs and browser hijackers
// on Windows. It updates its rules and itself.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"netclair/internal/fake"
	"netclair/internal/scan"
	"netclair/internal/ui"
	"netclair/internal/update"
)

// Set at build time, see the Makefile.
var (
	version   = "0.0.0"
	updateURL = ""
	publicKey = "" // base64
)

const usage = `NetClair %s

  netclair                          ouvre la fenêtre
  netclair scan [-json]             analyse, sans rien modifier
  netclair repair [-ids a,b] [-oui] répare les éléments détectés, ou ceux indiqués
  netclair sessions                 liste les réparations
  netclair restore SESSION [-ids 1,2]  annule une réparation
  netclair update                   met à jour les règles et le programme
  netclair demo                     ouvre la fenêtre sur une machine imaginaire
  netclair version

Option commune : -sans-maj pour ne pas chercher de mise à jour.
`

func main() {
	args := os.Args[1:]
	if len(args) == 1 && internal(args[0]) {
		return
	}
	if len(args) == 0 || args[0] == "-sans-maj" {
		if err := window(len(args) > 0, false); err != nil {
			fatal(err.Error())
		}
		return
	}
	if err := command(args[0], args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Erreur :", err)
		os.Exit(1)
	}
}

func client(dir string) *update.Client {
	key, err := update.ParsePublicKey(publicKey)
	if err != nil {
		key = nil // built without a key: Enabled reports false
	}
	return &update.Client{URL: updateURL, PublicKey: key, AppVersion: version,
		Platform: runtime.GOOS + "-" + runtime.GOARCH, Dir: dir}
}

// program returns the path of this program, without links. It is resolved only
// once: a link changed later must not lead to another file.
var program = sync.OnceValues(func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return update.Locate(exe)
})

func newApp(demo bool) (*ui.App, error) {
	a := &ui.App{Version: version, Demo: demo, Quit: func() { os.Exit(0) }}
	if demo {
		_, a.Sys = fake.Demo()
		ask := a.Sys.Antivirus
		a.Sys.Antivirus = func(path string, literal bool) (string, error) { // as slow as a real one, to show the progress
			time.Sleep(300 * time.Millisecond)
			return ask(path, literal)
		}
		a.Updater = &update.Client{}
		a.Load()
		return a, nil
	}
	sys, err := realSystem()
	if err != nil {
		return nil, err
	}
	a.Sys, a.Updater = sys, client(sys.Env.DataDir())
	a.Load()
	return a, nil
}

// replace installs a new version. Until release is called or this process ends,
// no other program can touch the new file.
func replace(v string, content []byte) (release func(), err error) {
	exe, err := program()
	if err != nil {
		return nil, err
	}
	return update.Replace(exe, content, update.ReportsVersion(v))
}

// install is replace for the command line, which starts the new version itself
// or ends: the new file stays held until then.
func install(v string, content []byte) error {
	_, err := replace(v, content)
	return err
}

// These commands are for this program only, which runs them without
// administrator rights.
const (
	windowCommand   = "fenetre-interne"
	shortcutCommand = "raccourci-interne"
)

// internal runs one of them, and reports whether name was one.
func internal(name string) bool {
	run := map[string]func() error{windowCommand: runWindow, shortcutCommand: runShortcut}[name]
	if run == nil {
		return false
	}
	if err := run(); err != nil {
		fmt.Println(err) // for the process that waits
		os.Exit(1)
	}
	return true
}

func window(noUpdate, demo bool) error {
	a, err := newApp(demo)
	if err != nil {
		return err
	}
	a.Confirm = confirmWindow
	a.Install = func(v string, content []byte) error {
		release, err := replace(v, content)
		if err != nil {
			return err
		}
		exe, err := program()
		if err != nil {
			return err
		}
		if err := exec.Command(exe).Start(); err != nil {
			release()
			return errors.Join(err, update.Rollback(exe))
		}
		return nil
	}
	if exe, err := program(); err == nil && !demo {
		go update.Cleanup(exe)
		go addShortcut(exe, a.Sys.Env.DataDir()) // not vital: tried again next time
	}
	addr, token, err := a.Serve()
	if err != nil {
		return err
	}
	if !noUpdate {
		go func() {
			if restart, _ := a.Update(context.Background()); restart { // the window shows the error
				a.Quit()
			}
		}()
	}
	return showWindow(context.Background(), addr, token)
}

func command(name string, args []string) error {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprintf(os.Stderr, usage, version) }
	noUpdate := fs.Bool("sans-maj", false, "")
	asJSON := fs.Bool("json", false, "")
	ids := fs.String("ids", "", "")
	yes := fs.Bool("oui", false, "")

	var session string
	if name == "restore" && len(args) > 0 {
		session, args = args[0], args[1:]
	}
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("argument inconnu : %s", fs.Arg(0))
	}

	switch name {
	case "version":
		fmt.Println(version)
		return nil
	case "help", "-h", "--help":
		fmt.Printf(usage, version)
		return nil
	case "demo":
		return window(true, true)
	case "update":
		return updateCommand()
	case "scan", "repair", "sessions", "restore":
	default:
		return fmt.Errorf("commande inconnue : %s (voir netclair help)", name)
	}

	a, err := newApp(false)
	if err != nil {
		return err
	}
	if (name == "scan" || name == "repair") && !*noUpdate {
		a.Install = install
		restart, err := a.Update(context.Background())
		if err != nil {
			fmt.Fprintln(os.Stderr, "Mise à jour impossible :", err)
		}
		if restart {
			return rerun()
		}
	}
	if st := a.Status(); st.Error || !st.Enabled {
		fmt.Fprintln(os.Stderr, st.Message)
	}

	last := -1
	a.Progress = func(p scan.Progress) {
		if p.Step != last {
			last = p.Step
			fmt.Fprintf(os.Stderr, "[%d/%d] %s\n", p.Step+1, len(p.Steps), p.Steps[p.Step])
		}
	}
	switch name {
	case "scan":
		rep := a.Scan()
		if *asJSON {
			e := json.NewEncoder(os.Stdout)
			e.SetIndent("", "  ")
			return e.Encode(rep)
		}
		fmt.Print(rep.Text())

	case "repair":
		rep := a.Scan()
		var chosen []string
		if *ids != "" {
			chosen = strings.Split(*ids, ",")
		}
		for _, f := range rep.Findings {
			if *ids == "" && f.Level == scan.Detected && len(f.Actions) > 0 {
				chosen = append(chosen, f.ID)
			}
		}
		fmt.Print(rep.Text())
		if len(chosen) == 0 {
			fmt.Println("\nRien à réparer d'office. Utilisez -ids pour choisir des éléments à vérifier.")
			return nil
		}
		fmt.Printf("\nÀ réparer : %s\n", strings.Join(chosen, ", "))
		if !*yes && !confirm("Continuer ? (oui/non) ") {
			return errors.New("annulé")
		}
		s, err := a.Repair(chosen)
		if s != nil {
			fmt.Print(s.Text())
		}
		return err

	case "sessions":
		list, err := a.Sessions()
		for _, s := range list {
			fmt.Println(s.Text())
		}
		return err

	case "restore":
		if session == "" {
			return errors.New("indiquez la session (voir netclair sessions)")
		}
		var records []int
		for _, v := range strings.FieldsFunc(*ids, func(r rune) bool { return r == ',' }) {
			n, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("numéro invalide : %s", v)
			}
			records = append(records, n)
		}
		s, err := a.Restore(session, records)
		if s != nil {
			fmt.Print(s.Text())
		}
		return err
	}
	return nil
}

func updateCommand() error {
	dir, err := dataDir()
	if err != nil {
		return err
	}
	a := &ui.App{Version: version, Updater: client(dir), Install: install}
	a.Load()
	restart, err := a.Update(context.Background())
	if err != nil {
		return err
	}
	if restart {
		fmt.Println("Nouvelle version installée.")
		return nil
	}
	fmt.Println(a.Status().Message)
	return nil
}

// rerun runs the new version with the same arguments and exits like it.
func rerun() error {
	exe, err := program()
	if err != nil {
		return err
	}
	c := exec.Command(exe, append(os.Args[1:], "-sans-maj")...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = c.Run()
	if x, ok := errors.AsType[*exec.ExitError](err); ok {
		os.Exit(x.ExitCode())
	}
	return err
}

func confirm(q string) bool {
	fmt.Print(q)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "oui" || line == "o"
}
