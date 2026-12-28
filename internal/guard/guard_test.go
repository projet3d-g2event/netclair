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
