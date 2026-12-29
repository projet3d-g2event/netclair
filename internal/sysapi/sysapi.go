// Package sysapi defines what the engine needs from the operating system.
// winsys implements it on Windows; fake implements it in memory.
package sysapi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"netclair/internal/winpath"
)

// ErrNotExist is returned for a missing file, key or value.
var ErrNotExist = errors.New("introuvable")

// Registry value types used by the engine.
const (
	RegSZ       uint32 = 1
	RegExpandSZ uint32 = 2
	RegDWORD    uint32 = 4
)

// Service start types.
const (
	StartAuto     uint32 = 2
	StartManual   uint32 = 3
	StartDisabled uint32 = 4
)

// Entry describes a file or a directory.
type Entry struct {
	Name string
	Dir  bool
	Link bool      // a link, a junction or another special file; set by ReadDir
	Time time.Time // last change, when known; set by ReadDir
}

// FS gives access to files. Paths are absolute Windows paths. Edit, Move and
// MkdirAll refuse a path that goes through a link.
type FS interface {
	Stat(path string) (Entry, error)
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte) error
	// Edit replaces the content of an existing file with the result of change,
	// and puts the old content back if the write fails. An error from change
	// leaves the file alone.
	Edit(path string, change func(old []byte) ([]byte, error)) error
	ReadDir(path string) ([]Entry, error)
	// Move renames a file or directory within a volume, without copying.
	Move(src, dst string) error
	MkdirAll(path string) error
	// RealPath resolves links and junctions.
	RealPath(path string) (string, error)
}

// Key names a registry key in the 64-bit or 32-bit view.
type Key struct {
	Path string `json:"path"` // for example HKLM\SOFTWARE\Example
	View int    `json:"view"` // 64 or 32
}

func (k Key) String() string {
	if k.View == 32 {
		return k.Path + " (32 bits)"
	}
	return k.Path
}

// Sub returns a subkey of k.
func (k Key) Sub(name string) Key { return Key{Path: k.Path + `\` + name, View: k.View} }

// Value is a raw registry value.
type Value struct {
	Name string `json:"name"`
	Type uint32 `json:"type"`
	Data []byte `json:"data"`
}

// Text renders the value for display and matching.
func (v Value) Text() string {
	switch v.Type {
	case RegSZ, RegExpandSZ:
		return DecodeUTF16(v.Data)
	case RegDWORD:
		if len(v.Data) >= 4 {
			return fmt.Sprint(binary.LittleEndian.Uint32(v.Data))
		}
	case 7: // REG_MULTI_SZ
		return strings.Join(strings.FieldsFunc(decode16(v.Data), func(r rune) bool { return r == 0 }), " ")
	}
	return fmt.Sprintf("(binaire, %d octets)", len(v.Data))
}

// StringValue builds a REG_SZ value.
func StringValue(name, s string) Value {
	return Value{Name: name, Type: RegSZ, Data: EncodeUTF16(s)}
}

// DWORDValue builds a REG_DWORD value.
func DWORDValue(name string, n uint32) Value {
	return Value{Name: name, Type: RegDWORD, Data: binary.LittleEndian.AppendUint32(nil, n)}
}

func decode16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// DecodeUTF16 decodes little-endian UTF-16 up to the first NUL.
func DecodeUTF16(b []byte) string {
	s, _, _ := strings.Cut(decode16(b), "\x00")
	return s
}

// EncodeUTF16 encodes s as NUL-terminated little-endian UTF-16.
func EncodeUTF16(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s + "\x00")) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// Registry gives access to the registry. A missing key or value gives
// ErrNotExist.
type Registry interface {
	SubKeys(k Key) ([]string, error)
	Values(k Key) ([]Value, error)
	GetValue(k Key, name string) (Value, error)
	// SetValue creates the key when needed.
	SetValue(k Key, v Value) error
	CreateKey(k Key) error
	DeleteValue(k Key, name string) error
	// DeleteKey deletes a key that has no subkeys.
	DeleteKey(k Key) error
}

// Service describes a Windows service.
type Service struct {
	Name    string
	Display string
	Binary  string // executable, or DLL for a svchost service
	Command string // full command line, when known
	Start   uint32
	Running bool
}

// Services controls Windows services.
type Services interface {
	List() ([]Service, error)
	SetStart(name string, start uint32) error
	Stop(name string) error
}

// Tasks controls scheduled tasks. Names look like \Folder\Task.
type Tasks interface {
	SetEnabled(name string, enabled bool) error
}

// Env holds the folders of the machine and of the current user.
type Env struct {
	SystemDrive     string // C:
	Windows         string
	ProgramFiles    string
	ProgramFilesX86 string
	ProgramData     string
	Profile         string
	Public          string
	AppData         string
	LocalAppData    string
	LocalLow        string
	Temp            string
	Downloads       string // can be on another drive
	// ShortcutDirs are searched for browser shortcuts.
	ShortcutDirs []string
	// Managed is true when the machine belongs to a domain.
	Managed bool
	// Warnings are shown to the user before a scan.
	Warnings []string
}

// Expand replaces the variables allowed in rules. %ProgramFiles% gives both the
// 64-bit and 32-bit folders. An unknown variable gives nothing.
func (e *Env) Expand(p string) []string {
	if !strings.HasPrefix(p, "%") {
		return nil
	}
	name, rest, ok := strings.Cut(p[1:], "%")
	if !ok {
		return nil
	}
	var roots []string
	switch strings.ToLower(name) {
	case "systemdrive":
		roots = []string{e.SystemDrive}
	case "programfiles":
		roots = []string{e.ProgramFiles}
		if !winpath.Equal(e.ProgramFiles, e.ProgramFilesX86) {
			roots = append(roots, e.ProgramFilesX86)
		}
	case "programdata":
		roots = []string{e.ProgramData}
	case "appdata":
		roots = []string{e.AppData}
	case "localappdata":
		roots = []string{e.LocalAppData}
	case "locallow":
		roots = []string{e.LocalLow}
	}
	var out []string
	for _, r := range roots {
		if r != "" {
			out = append(out, winpath.Join(r, rest))
		}
	}
	return out
}

// HostsFile returns the path of the hosts file.
func (e *Env) HostsFile() string { return winpath.Join(e.Windows, `System32\drivers\etc\hosts`) }

// DataDir is where the program keeps its quarantine, rules and reports.
func (e *Env) DataDir() string { return winpath.Join(e.ProgramData, "NetClair") }

// System bundles everything the engine uses.
type System struct {
	Env      Env
	FS       FS
	Reg      Registry
	Services Services
	Tasks    Tasks
	// Running returns those of the given executables that are running.
	Running func(exe ...string) []string
	// Antivirus asks the antivirus about a file, without changing anything. It
	// returns the name of the threat, empty for none, and ErrNotExist for a
	// missing file. Environment variables in path are replaced, unless it is
	// literal: a file can be named "%TEMP%.exe".
	Antivirus func(path string, literal bool) (threat string, err error)
	// ProxyChanged tells Windows that the proxy settings changed.
	ProxyChanged func()
}
