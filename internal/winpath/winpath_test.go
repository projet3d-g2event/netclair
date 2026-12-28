package winpath

import "testing"

func TestFromKernel(t *testing.T) {
	for in, want := range map[string]string{
		`\\?\C:\`:               `C:`,
		`\\?\C:\a\app.`:         `C:\a\app.`,
		`\\?\UNC\pc\part\a.exe`: `\\pc\part\a.exe`,
	} {
		if got := FromKernel(in); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
	if Same(`C:\a\app.`, `C:\a\app`) || !Same(`C:\A\App`, `c:/a/app`) {
		t.Error("comparaison")
	}
}
