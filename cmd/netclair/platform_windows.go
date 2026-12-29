package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
	"golang.org/x/sys/windows"

	"netclair/internal/sysapi"
	"netclair/internal/winpath"
	"netclair/internal/winsys"
)

func realSystem() (*sysapi.System, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("lancez NetClair en tant qu'administrateur")
	}
	sys, err := winsys.New()
	if err != nil {
		return nil, err
	}
	if err := winsys.SecureDir(sys.Env.DataDir()); err != nil {
		return nil, err
	}
	winsys.RemoveUnused(winpath.Join(sys.Env.DataDir(), "WebView2")) // from 1.1.4 and before
	return sys, nil
}

func dataDir() (string, error) {
	sys, err := realSystem()
	if err != nil {
		return "", err
	}
	return sys.Env.DataDir(), nil
}

var kernel32 = windows.NewLazySystemDLL("kernel32.dll")

// hideConsole closes the console that Windows opened for this program. A
// console shared with a command prompt is left alone.
func hideConsole() {
	var pids [2]uint32
	n, _, _ := kernel32.NewProc("GetConsoleProcessList").Call(uintptr(unsafe.Pointer(&pids[0])), 2)
	if n == 1 {
		kernel32.NewProc("FreeConsole").Call()
	}
}

// boxWriter shows the fatal errors of the WebView2 library, which logs them.
type boxWriter struct{}

func (boxWriter) Write(b []byte) (int, error) {
	fatal(strings.TrimSpace(string(b)))
	return len(b), nil
}

func fatal(msg string) {
	text, err := windows.UTF16PtrFromString(msg)
	if err != nil {
		return
	}
	title, _ := windows.UTF16PtrFromString("NetClair")
	windows.MessageBox(0, text, title, windows.MB_OK|windows.MB_ICONERROR)
}

// confirmWindow asks the user in a window of this process: Windows does not let
// programs without administrator rights answer it.
func confirmWindow(text string) bool {
	t, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return false
	}
	title, _ := windows.UTF16PtrFromString("NetClair")
	const yes = 6
	r, _ := windows.MessageBox(0, t, title, windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_ICONWARNING|windows.MB_SETFOREGROUND|windows.MB_TOPMOST)
	return r == yes
}

// view is what the window needs. It goes through a pipe, since other programs
// of the user can read a command line.
type view struct{ Addr, Token, Dir string }

// limitedCommand prepares a command of this program that runs without
// administrator rights. Call release after its end.
func limitedCommand(name string) (cmd *exec.Cmd, release func(), err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	limited, err := winsys.LimitedToken()
	if err != nil {
		return nil, nil, err
	}
	cmd = exec.Command(exe, name)
	// The manifest asks for an administrator. This tells Windows not to.
	// The user can set WEBVIEW2_ variables that open the browser to others.
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(v string) bool {
		return strings.HasPrefix(strings.ToUpper(v), "WEBVIEW2_")
	}), "__COMPAT_LAYER=RunAsInvoker")
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(limited), CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd, func() { limited.Close() }, nil
}

// requireLimited refuses to go on with administrator rights.
func requireLimited() error {
	// A limited token still counts as elevated, but its administrators group is
	// disabled.
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	if admin, err := windows.Token(0).IsMember(admins); err != nil || admin {
		return errors.Join(errors.New("cette partie de NetClair ne doit pas avoir les droits d'administrateur"), err)
	}
	return nil
}

// showWindow shows the interface until the user closes it, or until ctx ends.
// The window is another process, without administrator rights: a browser must
// not have them, and WebView2 does not always give them to its own processes.
func showWindow(ctx context.Context, addr, token string) error {
	if v, err := webviewloader.GetInstalledVersion(); err != nil || v == "" {
		return errors.New("Microsoft Edge WebView2 est absent de ce PC. Installez-le depuis le site de Microsoft, ou utilisez NetClair en ligne de commande : netclair scan")
	}
	cmd, release, err := limitedCommand(windowCommand)
	if err != nil {
		return err
	}
	defer release()
	dir, remove, err := winsys.BrowserDir()
	if err != nil {
		return err
	}
	defer remove()

	var failure bytes.Buffer
	cmd.Stdout = &failure
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("impossible d'ouvrir la fenêtre : %w", err)
	}
	hideConsole()
	// The window closes when this pipe does, even if this process is killed.
	defer context.AfterFunc(ctx, func() { in.Close() })()
	if err := json.NewEncoder(in).Encode(view{addr, token, dir}); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return fmt.Errorf("impossible d'ouvrir la fenêtre : %w", err)
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("la fenêtre s'est arrêtée : %s (%w)", strings.TrimSpace(failure.String()), err)
	}
	return nil
}

// runWindow is the process of the window.
func runWindow() error {
	if err := requireLimited(); err != nil {
		return err
	}
	var v view
	if err := json.NewDecoder(os.Stdin).Decode(&v); err != nil {
		return err
	}
	go func() {
		io.Copy(io.Discard, os.Stdin)
		os.Exit(0) // NetClair ended
	}()
	runtime.LockOSThread()
	log.SetFlags(0)
	log.SetOutput(boxWriter{})
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus:     true,
		DataPath:      v.Dir,
		WindowOptions: webview2.WindowOptions{Title: "NetClair", Width: 1080, Height: 780, Center: true, IconId: 1},
	})
	if w == nil {
		return errors.New("WebView2 ne démarre pas")
	}
	defer w.Destroy()
	// The token must not be in the address, which the browser writes in its
	// history.
	w.Init(fmt.Sprintf("if (location.origin === %q) window.netclairToken = %q;", v.Addr, v.Token))
	w.Navigate(v.Addr)
	w.Run()
	return nil
}
