package winsys

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

// limitedToken returns the rights of an ordinary user, for the same account.
func limitedToken(t *testing.T) windows.Token {
	t.Helper()
	advapi := windows.NewLazySystemDLL("advapi32.dll")
	const scopeUser, normalUser, open = 2, 0x20000, 1
	var level uintptr
	if r, _, err := advapi.NewProc("SaferCreateLevel").Call(scopeUser, normalUser, open, uintptr(unsafe.Pointer(&level)), 0); r == 0 {
		t.Fatal(err)
	}
	defer advapi.NewProc("SaferCloseLevel").Call(level)
	var token windows.Token
	if r, _, err := advapi.NewProc("SaferComputeTokenFromLevel").Call(level, 0, uintptr(unsafe.Pointer(&token)), 0, 0); r == 0 {
		t.Fatal(err)
	}
	sid, err := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if err != nil {
		t.Fatal(err)
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: sid, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(token, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		t.Fatal(err)
	}
	return token
}

// opens reports whether a WebView2 window with its data in dir shows a page.
func opens(t *testing.T, dir string, token windows.Token, wait time.Duration) bool {
	t.Helper()
	shown := make(chan bool, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/shown" {
			shown <- true
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<script>fetch("/shown")</script>`))
	}))
	defer srv.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestBrowserWindow$")
	cmd.Env = append(os.Environ(), "NETCLAIR_WINDOW="+srv.URL, "NETCLAIR_WINDOW_DIR="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(token)}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
		cmd.Wait()
	}()
	select {
	case <-shown:
		return true
	case <-time.After(wait):
		return false
	}
}

// TestBrowserWindow is the window that opens starts in another process.
func TestBrowserWindow(t *testing.T) {
	addr := os.Getenv("NETCLAIR_WINDOW")
	if addr == "" {
		t.Skip("lancé par TestBrowserDir")
	}
	runtime.LockOSThread()
	w := webview2.NewWithOptions(webview2.WebViewOptions{DataPath: os.Getenv("NETCLAIR_WINDOW_DIR")})
	if w == nil {
		t.Fatal("pas de fenêtre")
	}
	w.Navigate(addr)
	w.Run()
}

// WebView2 can start its browser with fewer rights than this program. With a
// SecureDir, as up to 1.1.4, the second window does not open.
func TestBrowserDir(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("droits d'administrateur nécessaires")
	}
	limited := limitedToken(t)
	defer limited.Close()
	for name, token := range map[string]windows.Token{"administrateur": 0, "droits limités": limited} {
		dir, remove, err := BrowserDir()
		if err != nil {
			t.Fatal(err)
		}
		if !opens(t, dir, token, time.Minute) {
			t.Errorf("%s : la fenêtre ne s'ouvre pas", name)
		}
		if remove(); exists(dir) {
			t.Errorf("%s : dossier non supprimé", name)
		}
	}
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}
