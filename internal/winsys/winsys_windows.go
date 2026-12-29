// Package winsys implements sysapi on a real Windows machine.
package winsys

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"netclair/internal/sysapi"
	"netclair/internal/winpath"
)

func wrap(what string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s : %w", what, sysapi.ErrNotExist)
	}
	return fmt.Errorf("%s : %w", what, err)
}

// New describes this machine and the current user.
func New() (*sysapi.System, error) {
	var env sysapi.Env
	for _, f := range []struct {
		id  *windows.KNOWNFOLDERID
		dst *string
	}{
		{windows.FOLDERID_Windows, &env.Windows}, {windows.FOLDERID_ProgramFiles, &env.ProgramFiles},
		{windows.FOLDERID_ProgramFilesX86, &env.ProgramFilesX86}, {windows.FOLDERID_ProgramData, &env.ProgramData},
		{windows.FOLDERID_Profile, &env.Profile}, {windows.FOLDERID_Public, &env.Public},
		{windows.FOLDERID_RoamingAppData, &env.AppData}, {windows.FOLDERID_LocalAppData, &env.LocalAppData},
		{windows.FOLDERID_LocalAppDataLow, &env.LocalLow},
	} {
		p, err := windows.KnownFolderPath(f.id, 0)
		if err != nil {
			return nil, fmt.Errorf("dossier système introuvable : %w", err)
		}
		*f.dst = winpath.Clean(p)
	}
	env.SystemDrive = filepath.VolumeName(env.Windows)
	env.Temp = winpath.Clean(os.TempDir())
	if p, err := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0); err == nil {
		env.Downloads = winpath.Clean(p)
	}
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Desktop, windows.FOLDERID_PublicDesktop,
		windows.FOLDERID_StartMenu, windows.FOLDERID_CommonStartMenu, windows.FOLDERID_QuickLaunch} {
		if p, err := windows.KnownFolderPath(id, 0); err == nil {
			env.ShortcutDirs = append(env.ShortcutDirs, winpath.Clean(p))
		}
	}
	env.Managed = inDomain()
	if other, err := otherUser(); err != nil {
		env.Warnings = append(env.Warnings, "Impossible de vérifier quel utilisateur est connecté : "+err.Error())
	} else if other {
		env.Warnings = append(env.Warnings, "NetClair s'exécute avec un autre compte que celui de la session Windows. Les réglages personnels analysés (proxy, démarrage, navigateurs) sont ceux de cet autre compte.")
	}
	return &sysapi.System{Env: env, FS: files{}, Reg: reg{}, Services: services{}, Tasks: tasks{env.Windows},
		Running: running, Antivirus: defender(env.ProgramFiles), ProxyChanged: proxyChanged}, nil
}

func inDomain() bool {
	var name *uint16
	var status uint32
	if err := windows.NetGetJoinInformation(nil, &name, &status); err != nil {
		return false
	}
	defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(name)))
	return status == windows.NetSetupDomainName
}

// otherUser reports whether the desktop belongs to another account, as when
// UAC asked for an administrator's password.
func otherUser() (bool, error) {
	shell := windows.GetShellWindow()
	if shell == 0 {
		return false, nil // no desktop
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(shell, &pid); err != nil {
		return false, err
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(p)
	var t windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &t); err != nil {
		return false, err
	}
	defer t.Close()
	desktop, err := t.GetTokenUser()
	if err != nil {
		return false, err
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	return !desktop.User.Sid.Equals(me.User.Sid), nil
}

// LimitedToken returns the rights of an ordinary user for the current account,
// to start a program that must not be an administrator.
func LimitedToken() (windows.Token, error) {
	advapi := windows.NewLazySystemDLL("advapi32.dll")
	const scopeUser, normalUser, open = 2, 0x20000, 1
	var level uintptr
	if r, _, err := advapi.NewProc("SaferCreateLevel").Call(scopeUser, normalUser, open, uintptr(unsafe.Pointer(&level)), 0); r == 0 {
		return 0, fmt.Errorf("SaferCreateLevel : %w", err)
	}
	defer advapi.NewProc("SaferCloseLevel").Call(level)
	var token windows.Token
	if r, _, err := advapi.NewProc("SaferComputeTokenFromLevel").Call(level, 0, uintptr(unsafe.Pointer(&token)), 0, 0); r == 0 {
		return 0, fmt.Errorf("SaferComputeTokenFromLevel : %w", err)
	}
	// The administrators group is now disabled, but the integrity level is still
	// the one of an administrator.
	sid, err := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if err == nil {
		label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: sid, Attributes: windows.SE_GROUP_INTEGRITY}}
		err = windows.SetTokenInformation(token, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size())
	}
	if err != nil {
		token.Close()
		return 0, err
	}
	return token, nil
}

const browserPrefix = "NetClair-WebView2-"

// BrowserDir creates a folder for the data of the WebView2 browser, and returns
// a function that deletes it. The browser runs with a LimitedToken, so the
// account needs access without its administrator rights: a SecureDir does not
// work. Nothing in this folder may be trusted, or be secret, and a program with
// administrator rights must not use it. It is new each time, with a name that
// nobody can prepare in advance.
func BrowserDir() (dir string, remove func(), err error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", nil, err
	}
	old, _ := filepath.Glob(filepath.Join(base, browserPrefix+"*"))
	for _, p := range old {
		RemoveUnused(p)
	}

	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", nil, err
	}
	sddl := "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me.User.Sid.String() + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return "", nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	dir = filepath.Join(base, browserPrefix+rand.Text())
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", nil, err
	}
	if err := windows.CreateDirectory(p, sa); err != nil { // fails if it exists
		return "", nil, wrap(dir, err)
	}
	return dir, func() {
		// The browser ends a little after its window.
		for range 50 {
			if RemoveUnused(dir) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}, nil
}

// RemoveUnused deletes a folder unless a program uses it: Windows then refuses
// to rename it. Links in the folder are deleted, not followed. Only
// administrators may be able to replace the folders above.
func RemoveUnused(dir string) bool {
	gone := filepath.Join(filepath.Dir(dir), browserPrefix+rand.Text())
	if err := os.Rename(dir, gone); err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	return os.RemoveAll(gone) == nil
}

// SecureDir creates a folder that only administrators can use. The quarantine
// is there: another account must not be able to change what a restore writes.
func SecureDir(path string) error {
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	err = windows.CreateDirectory(p, sa)
	if err == nil || !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return wrap(path, err)
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return wrap(path, err)
	}
	cur, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return wrap(path, err)
	}
	owner, _, err := cur.Owner()
	if err != nil {
		return wrap(path, err)
	}
	control, _, err := cur.Control()
	if err != nil {
		return wrap(path, err)
	}
	// Without a protected DACL the folder has the permissions of ProgramData,
	// where any account can create files.
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || control&windows.SE_DACL_PROTECTED == 0 || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(!owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) && !owner.IsWellKnown(windows.WinLocalSystemSid)) {
		return fmt.Errorf("%s n'a pas été créé par NetClair. Supprimez ou renommez ce dossier, puis relancez", path)
	}
	return nil
}

type files struct{}

func (files) Stat(p string) (sysapi.Entry, error) {
	i, err := os.Lstat(p)
	if err != nil {
		return sysapi.Entry{}, wrap(p, err)
	}
	return sysapi.Entry{Name: i.Name(), Dir: i.IsDir()}, nil
}

func (files) ReadFile(p string) ([]byte, error) {
	b, err := os.ReadFile(p)
	return b, wrap(p, err)
}

// WriteFile writes in place, to keep the permissions and attributes.
func (files) WriteFile(p string, data []byte) error {
	i, err := os.Stat(p)
	flags := os.O_WRONLY | os.O_TRUNC
	if errors.Is(err, fs.ErrNotExist) {
		flags |= os.O_CREATE | os.O_EXCL
	} else if err != nil {
		return wrap(p, err)
	} else if i.Mode()&0o200 == 0 { // read-only, as the hosts file often is
		if err := os.Chmod(p, 0o666); err != nil {
			return wrap(p, err)
		}
		defer os.Chmod(p, 0o444)
	}
	f, err := os.OpenFile(p, flags, 0o666)
	if err != nil {
		return wrap(p, err)
	}
	_, err = f.Write(data)
	return wrap(p, errors.Join(err, f.Sync(), f.Close()))
}

func (files) ReadDir(p string) ([]sysapi.Entry, error) {
	list, err := os.ReadDir(p)
	if err != nil {
		return nil, wrap(p, err)
	}
	out := make([]sysapi.Entry, len(list))
	for i, e := range list {
		// Dir is false for a junction: never followed.
		out[i] = sysapi.Entry{Name: e.Name(), Dir: e.IsDir(), Link: !e.IsDir() && !e.Type().IsRegular()}
		if info, err := e.Info(); err == nil {
			out[i].Time = info.ModTime()
		}
	}
	return out, nil
}

// dirPath gives a drive its root: "C:" alone means its current folder.
func dirPath(p string) string {
	if p = winpath.Clean(p); len(p) == 2 && p[1] == ':' {
		return p + `\`
	}
	return p
}

// folder is an open folder. What is done through it stays in that folder, even
// if its path is replaced with a link in the meantime. That matters because
// NetClair runs elevated in folders that other programs can write to.
type folder struct {
	*os.Root
	dir *os.File
}

func (d *folder) handle() windows.Handle { return windows.Handle(d.dir.Fd()) }

func (d *folder) Close() { d.dir.Close(); d.Root.Close() }

// openDir opens a folder, and refuses it when its path goes through a link.
func openDir(p string) (*folder, error) {
	r, err := os.OpenRoot(dirPath(p))
	if err != nil {
		return nil, wrap(p, err)
	}
	f, err := r.Open(".")
	if err != nil {
		r.Close()
		return nil, wrap(p, err)
	}
	d := &folder{r, f}
	real, err := finalPath(d.handle())
	if err == nil && !winpath.Same(real, p) {
		err = fmt.Errorf("passe par un lien vers %s", real)
	}
	if err != nil {
		d.Close()
		return nil, wrap(p, err)
	}
	return d, nil
}

func (files) Edit(p string, change func([]byte) ([]byte, error)) (err error) {
	defer func() { err = wrap(p, err) }()
	d, err := openDir(winpath.Dir(p))
	if err != nil {
		return err
	}
	defer d.Close()
	name := winpath.Base(p)
	i, err := d.Lstat(name)
	if err != nil {
		return err
	}
	if !i.Mode().IsRegular() {
		return errors.New("n'est pas un fichier ordinaire")
	}
	// Checked on the open file, before anything is changed and again on the
	// handle used to write.
	r, err := d.Open(name)
	if err != nil {
		return err
	}
	err = singleLink(r, p)
	r.Close()
	if err != nil {
		return err
	}
	if i.Mode()&0o200 == 0 { // read-only, as the hosts file often is
		if err := d.Chmod(name, 0o666); err != nil {
			return err
		}
		defer d.Chmod(name, 0o444)
	}
	f, err := d.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := singleLink(f, p); err != nil {
		return err
	}
	old, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	data, err := change(old)
	if err != nil {
		return err
	}
	// In place, to keep the permissions and attributes.
	write := func(b []byte) error {
		if _, err := f.WriteAt(b, 0); err != nil {
			return err
		}
		return errors.Join(f.Truncate(int64(len(b))), f.Sync())
	}
	if err := write(data); err != nil {
		return errors.Join(err, write(old))
	}
	return nil
}

// singleLink refuses a file that has another name elsewhere: writing to it
// would change that other file too. Windows itself uses such links, in folders
// that only administrators can write to.
func singleLink(f *os.File, p string) error {
	windir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return err
	}
	if winpath.Within(windir, p) {
		return nil
	}
	var i windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &i); err != nil {
		return err
	}
	if i.NumberOfLinks != 1 {
		return errors.New("lié à un autre fichier")
	}
	return nil
}

// Move renames through handles: neither side can be redirected by a link.
func (files) Move(src, dst string) error {
	from, err := openDir(winpath.Dir(src))
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := openDir(winpath.Dir(dst))
	if err != nil {
		return err
	}
	defer to.Close()

	name, err := windows.NewNTUnicodeString(winpath.Base(src))
	if err != nil {
		return wrap(src, err)
	}
	oa := &windows.OBJECT_ATTRIBUTES{RootDirectory: from.handle(), ObjectName: name, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(*oa))
	var h windows.Handle
	err = windows.NtCreateFile(&h, windows.DELETE|windows.SYNCHRONIZE, oa, &windows.IO_STATUS_BLOCK{}, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return wrap(src, ntError(err))
	}
	defer windows.CloseHandle(h)

	target, err := windows.UTF16FromString(winpath.Base(dst))
	if err != nil {
		return wrap(dst, err)
	}
	type info struct { // FILE_RENAME_INFORMATION
		replace uint32
		root    windows.Handle
		length  uint32
		name    [1]uint16
	}
	buf := make([]uint64, (int(unsafe.Sizeof(info{}))+2*len(target)+7)/8)
	i := (*info)(unsafe.Pointer(&buf[0]))
	i.replace, i.root, i.length = 1, to.handle(), uint32(2*(len(target)-1))
	copy(unsafe.Slice(&i.name[0], len(target)), target)
	err = windows.NtSetInformationFile(h, &windows.IO_STATUS_BLOCK{}, (*byte)(unsafe.Pointer(&buf[0])), uint32(8*len(buf)), windows.FileRenameInformation)
	return wrap(src, ntError(err))
}

func ntError(err error) error {
	if s, ok := err.(windows.NTStatus); ok {
		return s.Errno()
	}
	return err
}

func (files) MkdirAll(p string) error {
	base := winpath.Clean(p)
	for {
		_, err := os.Lstat(dirPath(base))
		if err == nil {
			break
		}
		up := winpath.Dir(base)
		if !errors.Is(err, fs.ErrNotExist) || up == "" {
			return wrap(p, err)
		}
		base = up
	}
	d, err := openDir(base)
	if err != nil {
		return err
	}
	defer d.Close()
	rel, ok := winpath.Rel(base, p)
	if !ok {
		return nil // exists
	}
	return wrap(p, d.MkdirAll(rel, 0o755))
}

func (files) RealPath(p string) (string, error) {
	name, err := windows.UTF16PtrFromString(dirPath(p))
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", wrap(p, err)
	}
	defer windows.CloseHandle(h)
	real, err := finalPath(h)
	return real, wrap(p, err)
}

func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return winpath.FromKernel(windows.UTF16ToString(buf[:n])), nil
		}
		buf = make([]uint16, n+1)
	}
}

type services struct{}

const servicesKey = `HKLM\SYSTEM\CurrentControlSet\Services`

// List reads the registry, because the service manager hides the details of
// some services.
func (services) List() ([]sysapi.Service, error) {
	root := sysapi.Key{Path: servicesKey, View: 64}
	names, err := reg{}.SubKeys(root)
	if err != nil {
		return nil, err
	}
	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("gestionnaire de services : %w", err)
	}
	defer m.Disconnect()
	var out []sysapi.Service
	for _, name := range names {
		k := root.Sub(name)
		get := func(k sysapi.Key, v string) string {
			val, err := reg{}.GetValue(k, v)
			if err != nil {
				return ""
			}
			return expand(val.Text())
		}
		var typ, start uint32
		fmt.Sscan(get(k, "Type"), &typ)
		fmt.Sscan(get(k, "Start"), &start)
		image := get(k, "ImagePath")
		if typ&windows.SERVICE_WIN32 == 0 || image == "" {
			continue // a driver, or not a service
		}
		s := sysapi.Service{Name: name, Display: get(k, "DisplayName"), Binary: executable(image), Command: image, Start: start}
		if strings.EqualFold(winpath.Base(s.Binary), "svchost.exe") {
			dll := get(k.Sub("Parameters"), "ServiceDll")
			if dll == "" {
				dll = get(k, "ServiceDll")
			}
			if dll != "" {
				s.Binary = dll
			}
		}
		if h, err := openService(m, name, windows.SERVICE_QUERY_STATUS); err == nil {
			if st, err := h.Query(); err == nil {
				s.Running = st.State != svc.Stopped
			}
			h.Close()
		}
		out = append(out, s)
	}
	return out, nil
}

func expand(s string) string {
	if x, err := registry.ExpandString(s); err == nil {
		return x
	}
	return s
}

// executable extracts the program from a service command line.
func executable(cmd string) string {
	cmd = strings.TrimPrefix(strings.TrimSpace(cmd), `\??\`)
	lower := strings.ToLower(cmd)
	windir := os.Getenv("SystemRoot")
	if strings.HasPrefix(lower, `\systemroot\`) {
		cmd = windir + cmd[len(`\systemroot`):]
	} else if strings.HasPrefix(lower, `system32\`) {
		cmd = windir + `\` + cmd
	}
	if rest, ok := strings.CutPrefix(cmd, `"`); ok {
		p, _, _ := strings.Cut(rest, `"`)
		return p
	}
	if i := strings.Index(strings.ToLower(cmd)+" ", ".exe "); i >= 0 {
		return cmd[:i+4]
	}
	p, _, _ := strings.Cut(cmd, " ")
	return p
}

func openService(m *mgr.Mgr, name string, access uint32) (*mgr.Service, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenService(m.Handle, p, access)
	if err != nil {
		return nil, fmt.Errorf("service %s : %w", name, err)
	}
	return &mgr.Service{Name: name, Handle: h}, nil
}

func withService(name string, access uint32, fn func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openService(m, name, access)
	if err != nil {
		return err
	}
	defer s.Close()
	return fn(s)
}

func (services) SetStart(name string, start uint32) error {
	return withService(name, windows.SERVICE_CHANGE_CONFIG, func(s *mgr.Service) error {
		return windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, start, windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil)
	})
}

func (services) Stop(name string) error {
	return withService(name, windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS, func(s *mgr.Service) error {
		st, err := s.Control(svc.Stop)
		if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return nil
		}
		for range 40 {
			if err != nil || st.State == svc.Stopped {
				return err
			}
			time.Sleep(250 * time.Millisecond)
			st, err = s.Query()
		}
		return errors.New("le service ne s'arrête pas")
	})
}

type tasks struct{ windir string }

func (t tasks) SetEnabled(name string, on bool) error {
	flag := "/DISABLE"
	if on {
		flag = "/ENABLE"
	}
	cmd := exec.Command(winpath.Join(t.windir, `System32\schtasks.exe`), "/Change", "/TN", name, flag)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("schtasks : %w : %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func running(exe ...string) []string {
	if len(exe) == 0 {
		return nil
	}
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return exe // unknown: assume they are running
	}
	defer windows.CloseHandle(h)
	active := map[string]bool{}
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		active[strings.ToLower(windows.UTF16ToString(e.ExeFile[:]))] = true
	}
	var out []string
	for _, n := range exe {
		if active[strings.ToLower(n)] {
			out = append(out, n)
		}
	}
	return out
}

// The name of a threat, such as PUA:Win32/Name, at the end of a line of
// MpCmdRun. The labels before it could be translated; paths have a backslash.
var threatName = regexp.MustCompile(`(?m)\s:\s+([A-Za-z]{2,}:[^\\\s]+)\s*$`)

// defender asks Microsoft Defender about one file. Defender only answers: it
// neither removes the file nor records the detection.
func defender(programFiles string) func(string, bool) (string, error) {
	exe := winpath.Join(programFiles, `Windows Defender\MpCmdRun.exe`)
	return func(p string, literal bool) (string, error) {
		if !literal {
			p = expand(p)
		}
		if !filepath.IsAbs(p) {
			return "", fmt.Errorf("%s : %w", p, sysapi.ErrNotExist)
		}
		i, err := os.Stat(p)
		switch {
		case errors.Is(err, windows.ERROR_INVALID_NAME), errors.Is(err, windows.ERROR_BAD_PATHNAME), errors.Is(err, windows.ERROR_FILENAME_EXCED_RANGE):
			// Windows cannot start a file with such a name either.
			return "", fmt.Errorf("%s : %w", p, sysapi.ErrNotExist)
		case err != nil:
			return "", wrap(p, err) // a file that exists but cannot be read is an error
		}
		if !i.Mode().IsRegular() {
			return "", fmt.Errorf("%s : %w", p, sysapi.ErrNotExist)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-Scan", "-ScanType", "3", "-File", p, "-DisableRemediation")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		out, err := cmd.Output()
		// The exit code is the same for a threat and for a failure.
		if m := threatName.FindSubmatch(out); m != nil {
			return string(m[1]), nil
		}
		if err != nil {
			if ctx.Err() != nil {
				err = errors.New("pas de réponse après 30 secondes")
			}
			return "", fmt.Errorf("MpCmdRun : %w", err)
		}
		return "", nil
	}
}

func proxyChanged() {
	const settingsChanged, refresh = 39, 37
	p := windows.NewLazySystemDLL("wininet.dll").NewProc("InternetSetOptionW")
	p.Call(0, settingsChanged, 0, 0)
	p.Call(0, refresh, 0, 0)
}
