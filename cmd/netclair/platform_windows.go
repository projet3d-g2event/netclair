package main

import (
	"errors"
	"log"
	"strings"
	"unsafe"

	"github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
	"golang.org/x/sys/windows"

	"netclair/internal/sysapi"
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
	return sys, winsys.SecureDir(sys.Env.DataDir())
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

func showWindow(addr string) error {
	if v, err := webviewloader.GetInstalledVersion(); err != nil || v == "" {
		return errors.New("Microsoft Edge WebView2 est absent de ce PC. Installez-le depuis le site de Microsoft, ou utilisez NetClair en ligne de commande : netclair scan")
	}
	dir, remove, err := winsys.BrowserDir()
	if err != nil {
		return err
	}
	defer remove()
	hideConsole()
	log.SetFlags(0)
	log.SetOutput(boxWriter{})
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus:     true,
		DataPath:      dir,
		WindowOptions: webview2.WindowOptions{Title: "NetClair", Width: 1080, Height: 780, Center: true},
	})
	if w == nil {
		return errors.New("impossible d'ouvrir la fenêtre")
	}
	defer w.Destroy()
	w.Navigate(addr)
	w.Run()
	return nil
}
