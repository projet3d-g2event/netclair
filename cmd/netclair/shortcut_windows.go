package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// addShortcut puts NetClair on the desktop, once for each place of the program:
// a shortcut that the user deleted does not come back. dataDir remembers it.
func addShortcut(exe, dataDir string) error {
	done := filepath.Join(dataDir, "shortcut.txt")
	old, err := os.ReadFile(done)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if string(old) == exe {
		return nil
	}
	// The user controls the desktop: administrator rights must not write there.
	cmd, release, err := limitedCommand(shortcutCommand)
	if err != nil {
		return err
	}
	defer release()
	if out, err := cmd.Output(); err != nil {
		return fmt.Errorf("raccourci : %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return os.WriteFile(done, []byte(exe), 0o600)
}

// runShortcut is the process that writes on the desktop.
func runShortcut() error {
	if err := requireLimited(); err != nil {
		return err
	}
	exe, err := program()
	if err != nil {
		return err
	}
	desktop, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0)
	if err != nil {
		return err
	}
	return writeShortcut(filepath.Join(desktop, "NetClair.lnk"), exe)
}

// comObject is a COM object; its methods are called by their position.
type comObject struct{ methods *[32]uintptr }

func (o *comObject) call(method int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.methods[method], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	if int32(r) < 0 {
		return windows.Errno(r)
	}
	return nil
}

// writeShortcut writes a shortcut to target, which gives it its icon.
func writeShortcut(file, target string) error {
	const (
		queryInterface, release                      = 0, 2     // IUnknown
		setDescription, setWorkingDirectory, setPath = 7, 9, 20 // IShellLinkW
		save                                         = 6        // IPersistFile
	)
	com := func(first uint32) windows.GUID {
		return windows.GUID{Data1: first, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	}
	class, linkID, fileID := com(0x00021401), com(0x000214F9), com(0x0000010B)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err != nil && err != windows.Errno(windows.S_FALSE) { // S_FALSE: already done
		return err
	}
	defer windows.CoUninitialize()
	var link, persist *comObject
	r, _, _ := windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance").Call(uintptr(unsafe.Pointer(&class)), 0, 1,
		uintptr(unsafe.Pointer(&linkID)), uintptr(unsafe.Pointer(&link)))
	if int32(r) < 0 {
		return windows.Errno(r)
	}
	defer link.call(release)
	for _, s := range []struct {
		method int
		text   string
	}{{setPath, target}, {setWorkingDirectory, filepath.Dir(target)}, {setDescription, "Nettoyeur d'adwares et de PUP"}} {
		p, err := windows.UTF16PtrFromString(s.text)
		if err != nil {
			return err
		}
		if err := link.call(s.method, uintptr(unsafe.Pointer(p))); err != nil {
			return err
		}
	}
	if err := link.call(queryInterface, uintptr(unsafe.Pointer(&fileID)), uintptr(unsafe.Pointer(&persist))); err != nil {
		return err
	}
	defer persist.call(release)
	p, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	return persist.call(save, uintptr(unsafe.Pointer(p)), 1)
}
