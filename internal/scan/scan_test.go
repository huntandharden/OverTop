package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScan(t *testing.T) {
	rules, err := ParseRules([]byte(`[
	 {"name":"mz","patterns":[{"hex":"4D 5A 90 00"}]},
	 {"name":"both","condition":"all","patterns":[{"text":"mimikatz","nocase":true},{"text":"sekurlsa","wide":true}]},
	 {"name":"none","patterns":[{"text":"absent"}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	data := append([]byte{0x4d, 0x5a, 0x90, 0x00}, []byte("MimiKatz ")...)
	for _, c := range []byte("sekurlsa") {
		data = append(data, c, 0)
	}
	got := ScanBytes(data, rules)
	if len(got) != 2 || got[0].Rule != "mz" || got[1].Rule != "both" || got[1].Hits != 2 {
		t.Fatalf("%+v", got)
	}
	p := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(p, data, 0o600)
	if m, err := ScanFile(p, rules); err != nil || len(m) != 2 {
		t.Fatalf("%v %v", m, err)
	}
	if _, err := ScanFile(t.TempDir(), rules); err == nil {
		t.Fatal("directory scanned")
	}
}

func TestParseRulesValidation(t *testing.T) {
	for _, bad := range []string{`not json`, `[{"name":"","patterns":[{"text":"a"}]}]`, `[{"name":"x","patterns":[]}]`,
		`[{"name":"x","patterns":[{"hex":"zz"}]}]`, `[{"name":"x","patterns":[{"text":"a","hex":"41"}]}]`, `[{"name":"x","condition":"some","patterns":[{"text":"a"}]}]`} {
		if _, err := ParseRules([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func FuzzParseRules(f *testing.F) {
	f.Add([]byte(`[{"name":"x","patterns":[{"text":"a"}]}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if rules, err := ParseRules(b); err == nil {
			ScanBytes([]byte("sample data"), rules)
		}
	})
}
