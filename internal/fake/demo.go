package fake

import (
	"netclair/internal/lnk"
	"netclair/internal/sysapi"
)

// Demo returns an imaginary infected machine.
func Demo() (*Machine, *sysapi.System) {
	m, sys := New()
	sys.Env.Warnings = []string{"MODE DÉMO : machine imaginaire, rien n'est lu ni modifié sur cet ordinateur."}
	r := reg{m}
	set := func(path string, view int, v sysapi.Value) { _ = r.SetValue(sysapi.Key{Path: path, View: view}, v) }

	m.AddFile(`C:\Program Files (x86)\ORBTR\orbiter.dll`, "demo")
	m.AddFile(`C:\Program Files (x86)\ORBTR\uninstall.exe`, "demo")
	m.AddFile(`C:\Program Files\Mozilla Firefox\firefox.exe`, "demo")
	set(`HKLM\SOFTWARE\ORBTR`, 32, sysapi.StringValue("ctid", "demo"))
	set(`HKLM\SOFTWARE\ORBTR\Settings`, 32, sysapi.DWORDValue("id", 1))
	m.AddService(sysapi.Service{Name: "Orbiter", Display: "Orbiter", Binary: `C:\Program Files (x86)\ORBTR\orbiter.dll`, Start: sysapi.StartAuto, Running: true})
	m.AddService(sysapi.Service{Name: "Spooler", Display: "Spouleur d'impression", Binary: `C:\Windows\System32\spoolsv.exe`, Start: sysapi.StartAuto, Running: true})

	const run = `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
	set(run, 64, sysapi.StringValue("OneDrive", `"C:\Users\Demo\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background`))
	set(run, 64, sysapi.StringValue("Updater", `C:\Users\Demo\AppData\Local\Temp\upd\updater.exe`))
	set(run, 64, sysapi.StringValue("Home", `"C:\Program Files\Google\Chrome\Application\chrome.exe" http://search.conduit.com/?ctid=demo`))

	const setup = `C:\Users\Demo\Downloads\JeuGratuit_Setup.exe`
	m.AddFile(setup, "demo")
	m.AddFile(`C:\Users\Demo\Downloads\facture.exe`, "demo")
	m.Threats[low(setup)] = "PUA:Win32/Demo"
	const hidden = `C:\ProgramData\PromoData\bin\maj.exe`
	m.AddFile(hidden, "demo")
	m.Threats[low(hidden)] = "Adware:Win32/Demo"
	const helper = `C:\Program Files\PromoHelper\promo.exe`
	m.AddFile(helper, "demo")
	m.Threats[low(helper)] = "Adware:Win32/Demo"
	set(run, 64, sysapi.StringValue("PromoHelper", `"`+helper+`" /tray`))

	const nt = `\SOFTWARE\Microsoft\Windows NT\CurrentVersion\`
	set(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`, 64, sysapi.StringValue("Aide", `C:\Program Files\Aide\aide.exe`))
	set("HKLM"+nt+"Winlogon", 64, sysapi.StringValue("Shell", "explorer.exe"))
	set("HKLM"+nt+"Winlogon", 64, sysapi.StringValue("Userinit", `C:\Windows\system32\userinit.exe,C:\Program Files\Aide\aide.exe`))
	set("HKLM"+nt+"Windows", 32, sysapi.StringValue("AppInit_DLLs", `C:\Program Files\Aide\aide.dll`))
	set("HKLM"+nt+`Image File Execution Options\regedit.exe`, 64, sysapi.StringValue("Debugger", `C:\Program Files\Aide\aide.exe`))
	const toolbar = `C:\Program Files (x86)\Barre\barre.dll`
	const barID = `{0a0a0a0a-1111-2222-3333-444444444444}`
	m.AddFile(toolbar, "demo")
	m.Threats[low(toolbar)] = "Adware:Win32/DemoBar"
	set(`HKLM\SOFTWARE\Classes\CLSID\`+barID+`\InprocServer32`, 32, sysapi.StringValue("", toolbar))
	set(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects\`+barID, 32, sysapi.StringValue("", "Barre"))
	set(`HKCU\SOFTWARE\Microsoft\Internet Explorer\Main`, 64, sysapi.StringValue("Start Page", "http://search.conduit.com/?ie=1"))
	set(`HKCU\SOFTWARE\Microsoft\Internet Explorer\SearchScopes\{demo}`, 64, sysapi.StringValue("URL", "http://search.conduit.com/?q={searchTerms}"))

	const inet = `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings`
	set(inet, 64, sysapi.DWORDValue("ProxyEnable", 1))
	set(inet, 64, sysapi.StringValue("ProxyServer", "127.0.0.1:8877"))

	m.AddFile(sys.Env.HostsFile(), "# hosts\r\n127.0.0.1 localhost\r\n0.0.0.0 ads.example.com\r\n127.0.0.1 www.malwarebytes.com\r\n203.0.113.7 www.example.org\r\n192.168.1.10 nas.example.net\r\n")
	set(`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{demo-1}`, 64, sysapi.StringValue("NameServer", "203.0.113.53,203.0.113.54"))
	set(`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{demo-2}`, 64, sysapi.StringValue("NameServer", "1.1.1.1"))

	set(`HKLM\SOFTWARE\Policies\Google\Chrome`, 64, sysapi.StringValue("HomepageLocation", "https://search.conduit.com/"))
	set(`HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist`, 64, sysapi.StringValue("1", "aaaabbbbccccddddeeeeffffgggghhhh;https://updates.example.com/crx"))

	const profile = `C:\Users\Demo\AppData\Local\Google\Chrome\User Data\Default`
	m.AddFile(profile+`\Extensions\aaaabbbbccccddddeeeeffffgggghhhh\1.0_0\manifest.json`,
		`{"name":"__MSG_appName__","default_locale":"fr","chrome_settings_overrides":{"search_provider":{"search_url":"https://find.example.com/?q={searchTerms}"}}}`)
	m.AddFile(profile+`\Extensions\aaaabbbbccccddddeeeeffffgggghhhh\1.0_0\_locales\fr\messages.json`, `{"appname":{"message":"Recherche Facile (démo)"}}`)
	m.AddFile(profile+`\Extensions\hhhhggggffffeeeeddddccccbbbbaaaa\2.0_0\manifest.json`, `{"name":"Bloc-notes (démo)"}`)
	m.AddFile(profile+`\Preferences`, `{"homepage":"http://search.conduit.com/"}`)

	m.AddFile(`C:\Users\Demo\AppData\Roaming\Mozilla\Firefox\Profiles\demo.default\prefs.js`,
		"user_pref(\"browser.startup.homepage\", \"http://search.conduit.com/?a=1\");\r\nuser_pref(\"app.version\", \"1\");\r\n")

	m.AddFile(`C:\Users\Demo\Desktop\Google Chrome.lnk`, string(lnk.Build(`C:\Program Files\Google\Chrome\Application\chrome.exe`, `--profile-directory="Default" http://search.conduit.com/`)))
	m.AddFile(`C:\Users\Demo\Desktop\Messagerie.lnk`, string(lnk.Build(`C:\Program Files\Google\Chrome\Application\chrome.exe`, `--app=https://mail.example.com/`)))

	m.AddFile(`C:\Windows\System32\Tasks\OpenOffers`, `<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>cmd.exe</Command><Arguments>/c start https://offers.example.com</Arguments></Exec></Actions></Task>`)
	return m, sys
}
