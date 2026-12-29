package guard_test

import (
	"testing"

	"netclair/internal/fake"
	"netclair/internal/guard"
	"netclair/internal/sysapi"
)

func TestMove(t *testing.T) {
	_, sys := fake.New()
	const local = `C:\Users\Demo\AppData\Local`
	const ext = `\User Data\Default\Extensions\aaaabbbbccccddddeeeeffffgggghhhh`
	for path, want := range map[string]bool{
		`C:\Program Files\ORBTR`:                 true,
		`C:\Program Files (x86)\ORBTR\x.dll`:     true,
		`C:\SearchProtect`:                       true,
		`C:\Users\Demo\AppData\LocalLow\Conduit`: true,
		local + `\Google\Chrome` + ext:           true,

		local + `\Google\Chrome` + ext + `\..\..`: false,
		local + `\Google\Chrome\User Data`:        false,
		local + `\Google`:                         false,
		local:                                     false,
		`C:\`:                                     false,
		`C:`:                                      false,
		``:                                        false,
		`C:\Windows`:                              false,
		`C:\Windows.`:                             false,
		`c:/windows/system32`:                     false,
		`\\?\C:\Windows\System32`:                 false,
		`C:\WINDOW~1\System32`:                    false,
		`C:\Program Files`:                        false,
		`C:\Program Files\ORBTR\..`:               false,
		`C:\Program Files\ORBTR\..\..\Windows`:    false,
		`C:\Program Files\Windows Defender`:       false,
		`C:\Program Files\Microsoft Office`:       false,
		`C:\Program Files\Common Files\X`:         false,
		`C:\ProgramData\Microsoft\Windows`:        false,
		`C:\ProgramData\NetClair\Quarantine`:      false,
		`C:\Users\Demo`:                           false,
		`C:\Users\Demo\Documents\travail`:         false,
		`C:\Users\Autre\AppData\Local\X`:          false,
		`C:\Users\Demo\AppData\Roaming\Mozilla\Firefox`: false,
		`D:\Truc`:                     false,
		`\\serveur\partage\X`:         false,
		`C:\Program Files\ORBTR:flux`: false,
		`C:\$Recycle.Bin\X`:           false,
		`C:\Users\Demo\AppData\Roaming\Microsoft\Office`: false,
	} {
		if err := guard.Static(sys, guard.Action{Kind: guard.Move, Path: path}); (err == nil) != want {
			t.Errorf("%q : autorisé = %v, attendu %v", path, err == nil, want)
		}
	}
}

func TestRegistry(t *testing.T) {
	_, sys := fake.New()
	key := func(p string) guard.Action {
		return guard.Action{Kind: guard.RegKeyDelete, Key: sysapi.Key{Path: p, View: 64}}
	}
	val := func(p string) guard.Action {
		return guard.Action{Kind: guard.RegDelete, Key: sysapi.Key{Path: p, View: 64}}
	}
	const cv = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion`
	for _, c := range []struct {
		a    guard.Action
		want bool
	}{
		{key(`HKLM\SOFTWARE\ORBTR`), true},
		{key(cv + `\Uninstall\SearchProtect`), true},
		{key(`HKCU\Software\Google\Chrome\Extensions\abc`), true},
		{key(`HKLM\SOFTWARE`), false},
		{key(`HKLM\SOFTWARE\`), false},
		{key(`HKLM\SOFTWARE\\Microsoft`), false},
		{key(`HKLM\SOFTWARE\Microsoft`), false},
		{key(cv), false},
		{key(cv + `\Uninstall`), false},
		{key(cv + `\Run`), false},
		{key(`HKLM\SOFTWARE\Wow6432Node\Microsoft`), false},
		{key(`HKLM\SOFTWARE\Classes`), false},
		{key(`HKLM\SOFTWARE\Google`), false},
		{key(`HKLM\SYSTEM\CurrentControlSet\Services\Orbiter`), false},
		{key(`HKU\X\Y`), false},
		{val(cv + `\Run`), true},
		{val(`HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist`), true},
		{val(`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{a}`), true},
		{val(`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`), false},
		{val(`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`), false},
		{val(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`), false},
	} {
		if err := guard.Static(sys, c.a); (err == nil) != c.want {
			t.Errorf("%s : autorisé = %v, attendu %v", c.a, err == nil, c.want)
		}
	}
}

func TestOthers(t *testing.T) {
	m, sys := fake.New()
	m.AddService(sysapi.Service{Name: "Bad", Binary: `C:\Program Files\Bad\bad.exe`})
	m.AddService(sysapi.Service{Name: "Spooler", Binary: `C:\Windows\System32\spoolsv.exe`})
	m.AddService(sysapi.Service{Name: "Vide"})
	for _, c := range []struct {
		a    guard.Action
		want bool
	}{
		{guard.Action{Kind: guard.ServiceDisable, Name: "bad"}, true},
		{guard.Action{Kind: guard.ServiceDisable, Name: "Spooler"}, false},
		{guard.Action{Kind: guard.ServiceDisable, Name: "Vide"}, false},
		{guard.Action{Kind: guard.ServiceDisable, Name: "Absent"}, false},
		{guard.Action{Kind: guard.TaskDisable, Name: `\OpenOffers`}, true},
		{guard.Action{Kind: guard.TaskDisable, Name: `\Microsoft\Windows\Defrag`}, false},
		{guard.Action{Kind: guard.TaskDisable, Name: `\x\..\Microsoft\Windows\Defrag`}, false},
		{guard.Action{Kind: guard.LineRemove, Path: sys.Env.HostsFile()}, true},
		{guard.Action{Kind: guard.LineRemove, Path: `C:\Windows\win.ini`}, false},
		{guard.Action{Kind: guard.LnkArgs, Path: `C:\Users\Demo\Desktop\a.lnk`}, true},
		{guard.Action{Kind: guard.LnkArgs, Path: `C:\Users\Demo\Desktop\a.exe`}, false},
		{guard.Action{Kind: guard.LnkArgs, Path: `C:\Windows\a.lnk`}, false},
		{guard.Action{Kind: "format"}, false},
	} {
		if err := guard.Static(sys, c.a); (err == nil) != c.want {
			t.Errorf("%s : autorisé = %v, attendu %v", c.a, err == nil, c.want)
		}
	}
}

func TestJunction(t *testing.T) {
	m, sys := fake.New()
	m.AddFile(`C:\Program Files\Bad\System32\x.dll`, "x")
	a := guard.Action{Kind: guard.Move, Path: `C:\Program Files\Bad\System32`}
	if err := guard.Check(sys, a); err != nil {
		t.Fatal(err)
	}
	m.Links[`C:\Program Files\Bad`] = `C:\Windows`
	if err := guard.Check(sys, a); err == nil {
		t.Fatal("jonction vers Windows acceptée")
	}
}

// Only some values of the sensitive keys can be changed, some of them only
// back to normal.
func TestNamedValues(t *testing.T) {
	_, sys := fake.New()
	const nt = `\SOFTWARE\Microsoft\Windows NT\CurrentVersion\`
	const ie = `HKCU\SOFTWARE\Microsoft\Internet Explorer\`
	del := func(p, name string) guard.Action {
		return guard.Action{Kind: guard.RegDelete, Key: sysapi.Key{Path: p, View: 64}, ValueName: name}
	}
	set := func(p, name, text string) guard.Action {
		v := sysapi.StringValue(name, text)
		return guard.Action{Kind: guard.RegSet, Key: sysapi.Key{Path: p, View: 64}, Set: &v}
	}
	for _, c := range []struct {
		a    guard.Action
		want bool
	}{
		{set("HKLM"+nt+"Winlogon", "Shell", "explorer.exe"), true},
		{set("HKLM"+nt+"Winlogon", "Userinit", `C:\Windows\system32\userinit.exe,`), true},
		{set("HKLM"+nt+"Winlogon", "Shell", `C:\x.exe`), false},
		{set("HKLM"+nt+"Winlogon", "Shell", ""), false},
		{set("HKLM"+nt+"Winlogon", "Userinit", "explorer.exe"), false},
		{set("HKLM"+nt+"Winlogon", "Autres", "explorer.exe"), false},
		{del("HKLM"+nt+"Winlogon", "Shell"), false},
		{del("HKLM"+nt+"Winlogon", "Userinit"), false},
		{del("HKCU"+nt+"Winlogon", "Shell"), true},
		{del("HKCU"+nt+"Winlogon", "Autre"), false},
		{set("HKLM"+nt+"Windows", "AppInit_DLLs", ""), true},
		{set("HKLM"+nt+"Windows", "AppInit_DLLs", `C:\x.dll`), false},
		{del("HKLM"+nt+"Windows", "AppInit_DLLs"), false},
		{set("HKCU"+nt+"Windows", "Load", ""), true},
		{set("HKCU"+nt+"Windows", "Device", ""), false},
		{del("HKLM"+nt+`Image File Execution Options\a.exe`, "Debugger"), true},
		{del("HKLM"+nt+`Image File Execution Options\a.exe\0`, "debugger"), true},
		{del("HKLM"+nt+`Image File Execution Options\a.exe`, "MitigationOptions"), false},
		{del("HKLM"+nt+"Image File Execution Options", "Debugger"), false},
		{set("HKLM"+nt+`Image File Execution Options\a.exe`, "Debugger", ""), false},
		{del("HKLM"+nt+`SilentProcessExit\a.exe`, "MonitorProcess"), true},
		{del("HKLM"+nt+`SilentProcessExit\a.exe`, "ReportingMode"), false},
		{del(ie+"Main", "Start Page"), true},
		{del(ie+"Main", "Autre"), false},
		{del(ie+"Toolbar", "{0a0a0a0a-1111-2222-3333-444444444444}"), true},
		{del(ie+"Toolbar", "Locked"), false},
		{guard.Action{Kind: guard.RegKeyDelete, Key: sysapi.Key{Path: "HKLM" + nt + `Image File Execution Options\a.exe`, View: 64}}, false},
		{guard.Action{Kind: guard.RegKeyDelete, Key: sysapi.Key{Path: ie + `SearchScopes\{a}`, View: 64}}, true},
		{guard.Action{Kind: guard.RegKeyDelete, Key: sysapi.Key{Path: ie + "SearchScopes", View: 64}}, false},
		{guard.Action{Kind: guard.RegKeyDelete, Key: sysapi.Key{Path: ie + "Main", View: 64}}, false},
	} {
		if err := guard.Static(sys, c.a); (err == nil) != c.want {
			t.Errorf("%s [%s] : autorisé = %v, attendu %v", c.a, c.a.ValueName, err == nil, c.want)
		}
	}
}

func TestDownloads(t *testing.T) {
	for _, c := range []struct {
		dir, path string
		want      bool
	}{
		{`D:\Downloads`, `D:\Downloads\a.exe`, true},
		{`D:\Downloads`, `d:/downloads/A.MSI`, true},
		{`C:\Users\Demo\Downloads`, `C:\Users\Demo\Downloads\a.exe`, true},
		{`D:\Downloads`, `D:\Downloads\a.pdf`, false},
		{`D:\Downloads`, `D:\Downloads\x\a.exe`, false},
		{`D:\Downloads`, `D:\Downloads\..\a.exe`, false},
		{`D:\Downloads`, `D:\Downloads`, false},
		{`D:\Downloads`, `D:\Downloads\a.exe:b.exe`, false},
		{`D:\Downloads`, `C:\a.exe`, false},
		{`C:\Windows`, `C:\Windows\explorer.exe`, false},
		{`C:\Program Files\X`, `C:\Program Files\X\a.exe`, false},
		{`\\serveur\partage`, `\\serveur\partage\a.exe`, false},
		{``, `D:\a.exe`, false},
		{``, `C:\Users\Demo\AppData\Local\Temp\x\y\a.exe`, true},
		{``, `C:\Windows\Temp\a.ps1`, true},
		{``, `C:\Windows\Temp\..\a.exe`, false},
		{``, `C:\Windows\Temp`, false},
		{``, `C:\ProgramData\X\a.exe`, true},
		{``, `C:\ProgramData\Microsoft\Windows Defender\a.exe`, false},
		{``, `C:\ProgramData\NetClair\a.exe`, false},
		{``, `C:\ProgramData\MicrosoftUpdate\a.exe`, true},
		{``, `C:\Users\Demo\AppData\Local\Windows Helper\a.exe`, true},
		{``, `C:\ProgramData\Package Cache\a.exe`, false},
		{``, `C:\Users\Demo\AppData\Roaming\X\a.vbs`, true},
		{``, `C:\Users\Demo\AppData\Local\Packages\X\a.exe`, false},
		{``, `C:\Users\Demo\AppData\Local\X\a.dat`, false},
		{``, `C:\Users\Autre\AppData\Local\X\a.exe`, false},
	} {
		_, sys := fake.New()
		sys.Env.Downloads = c.dir
		if err := guard.Static(sys, guard.Action{Kind: guard.Block, Path: c.path}); (err == nil) != c.want {
			t.Errorf("%s dans %q : %v, attendu %v", c.path, c.dir, err, c.want)
		}
	}
}

// The user can point TEMP anywhere: it must not open the rest of the disk.
func TestTempFolder(t *testing.T) {
	for _, c := range []struct {
		temp, path string
		want       bool
	}{
		{`D:\Temp`, `D:\Temp\x\a.exe`, true},
		{`C:\Users`, `C:\Users\Autre\a.exe`, false},
		{`C:\Windows`, `C:\Windows\explorer.exe`, false},
		{`C:\Program Files`, `C:\Program Files\X\a.exe`, false},
		{`C:`, `C:\X\a.exe`, false},
	} {
		_, sys := fake.New()
		sys.Env.Temp = c.temp
		if err := guard.Static(sys, guard.Action{Kind: guard.Block, Path: c.path}); (err == nil) != c.want {
			t.Errorf("%s avec TEMP=%s : %v, attendu %v", c.path, c.temp, err, c.want)
		}
	}
}
