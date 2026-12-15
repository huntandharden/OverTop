package detect

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/huntandharden/OverTop/internal/hal"
)

const sigmaPS = `
title: Encoded PowerShell from Office
id: t-1
level: high
tags: [attack.execution, attack.t1059.001]
logsource: {category: process_creation, product: windows}
detection:
  sel_img:
    Image|endswith: '\powershell.exe'
  sel_parent:
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
  sel_cmd:
    CommandLine|contains|all:
      - ' -enc'
      - 'hidden'
  filter:
    User: SYSTEM
  condition: sel_img and 1 of sel_parent* and sel_cmd and not filter
`

func TestSigmaMatchAndFilter(t *testing.T) {
	r, err := ParseSigma([]byte(sigmaPS))
	if err != nil {
		t.Fatal(err)
	}
	if r.Technique != "T1059.001" || r.Confidence != High || r.ID != "sigma:t-1" {
		t.Fatalf("metadata: %+v", r)
	}
	mk := func(user string) []hal.ProcessSnapshot {
		return []hal.ProcessSnapshot{
			{PID: 1, Name: "WINWORD.EXE", ExePath: `C:\Office\WINWORD.EXE`},
			{PID: 2, PPID: 1, Name: "powershell.exe", ExePath: `C:\Windows\System32\POWERSHELL.EXE`, CommandLine: `powershell -ENC AAAA -w hidden`, Username: user},
		}
	}
	if fs := Evaluate(mk("bob"), []Rule{r}); len(fs) != 1 || fs[0].PID != 2 {
		t.Fatalf("want 1 hit on pid 2: %+v", fs)
	}
	if fs := Evaluate(mk("SYSTEM"), []Rule{r}); len(fs) != 0 {
		t.Fatalf("filter must suppress: %+v", fs)
	}
	// Not under Office: no hit.
	p := mk("bob")
	p[1].PPID = 0
	if fs := Evaluate(p, []Rule{r}); len(fs) != 0 {
		t.Fatalf("parent missing: %+v", fs)
	}
}

func TestSigmaRejectsUnsupported(t *testing.T) {
	bad := map[string]string{
		"logsource":  "title: x\nlogsource: {category: process_access}\ndetection: {s: {Image: a}, condition: s}",
		"field":      "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Hashes: a}, condition: s}",
		"modifier":   "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Image|base64: a}, condition: s}",
		"condition":  "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Image: a}, condition: s and}",
		"unknownsel": "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Image: a}, condition: t}",
		"regexp":     "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Image|re: '('}, condition: s}",
		"notitle":    "logsource: {category: process_creation}\ndetection: {s: {Image: a}, condition: s}",
	}
	for n, y := range bad {
		if _, err := ParseSigma([]byte(y)); err == nil {
			t.Errorf("%s: expected error", n)
		}
	}
}

func TestSigmaWildcardAndRegexAndAll(t *testing.T) {
	y := "title: w\nlogsource: {category: process_creation}\ndetection:\n  a: {Image: '*\\cmd.exe'}\n  b: {CommandLine|re: 'whoami|net\\s+user'}\n  condition: all of them\n"
	r, err := ParseSigma([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	hit := []hal.ProcessSnapshot{{PID: 1, Name: "cmd.exe", ExePath: `C:\Windows\System32\cmd.exe`, CommandLine: "cmd /c NET  USER"}}
	if len(Evaluate(hit, []Rule{r})) != 1 {
		t.Fatal("expected a hit")
	}
	miss := []hal.ProcessSnapshot{{PID: 1, Name: "cmd.exe", ExePath: `C:\Windows\System32\cmd.exe`, CommandLine: "cmd /c dir"}}
	if len(Evaluate(miss, []Rule{r})) != 0 {
		t.Fatal("unexpected hit")
	}
}

func TestLoadSigmaDir(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "ok.yml"), []byte(sigmaPS), 0o600)
	os.WriteFile(filepath.Join(d, "bad.yaml"), []byte("title: x\nlogsource: {category: dns}\ndetection: {s: {Image: a}, condition: s}"), 0o600)
	rules, errs := LoadSigmaDir(d)
	if len(rules) != 1 || len(errs) != 1 {
		t.Fatalf("rules=%d errs=%v", len(rules), errs)
	}
	if r, e := LoadSigmaDir(filepath.Join(d, "missing")); len(r) != 0 || len(e) != 0 {
		t.Fatal("missing dir must be silent")
	}
}

func FuzzParseSigma(f *testing.F) {
	f.Add([]byte(sigmaPS))
	f.Fuzz(func(t *testing.T, b []byte) { ParseSigma(b) })
}

func TestSigmaEventCategories(t *testing.T) {
	mk := func(y string) Rule {
		r, err := ParseSigma([]byte(y))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	net := mk("title: C2 port\nlogsource: {category: network_connection}\ndetection: {s: {Image|endswith: '\\winword.exe', DestinationPort: ['4444', '1337']}, condition: s}")
	dns := mk("title: DGA-ish\nlogsource: {category: dns_query}\ndetection: {s: {QueryName|endswith: '.onion.example'}, condition: s}")
	file := mk("title: Startup drop\nlogsource: {category: file_event}\ndetection: {s: {TargetFilename|contains: '\\Start Menu\\Programs\\Startup\\'}, condition: s}")
	reg := mk("title: Run key\nlogsource: {category: registry_set}\ndetection: {s: {TargetObject|contains: '\\CurrentVersion\\Run'}, condition: s}")
	img := mk("title: Unsigned dll from temp\nlogsource: {category: image_load}\ndetection: {s: {ImageLoaded|contains: '\\Temp\\'}, condition: s}")
	rules := []Rule{net, dns, file, reg, img}
	evs := []Event{
		{Category: "network_connection", PID: 1, Process: "WINWORD.EXE", Fields: map[string]string{"Image": `C:\Office\WINWORD.EXE`, "DestinationIp": "10.0.0.5", "DestinationPort": "4444"}},
		{Category: "network_connection", PID: 2, Process: "chrome.exe", Fields: map[string]string{"Image": `C:\c\chrome.exe`, "DestinationPort": "443"}},
		{Category: "dns_query", PID: 3, Fields: map[string]string{"QueryName": "a.onion.example"}},
		{Category: "file_event", PID: 4, Fields: map[string]string{"TargetFilename": `C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk`}},
		{Category: "registry_set", PID: 5, Fields: map[string]string{"TargetObject": `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\evil`}},
		{Category: "image_load", PID: 6, Fields: map[string]string{"ImageLoaded": `C:\Users\u\AppData\Local\Temp\x.dll`}},
		{Category: "file_event", PID: 7, Fields: map[string]string{"TargetFilename": `C:\Windows\notepad.txt`}},
	}
	got := map[string]uint32{}
	for _, f := range EvaluateEvents(evs, rules) {
		got[f.Title] = f.PID
	}
	want := map[string]uint32{"C2 port": 1, "DGA-ish": 3, "Startup drop": 4, "Run key": 5, "Unsigned dll from temp": 6}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: pid %d want %d", k, got[k], v)
		}
	}
	// Event rules must not fire in process evaluation, and process rules must not see events.
	if fs := Evaluate([]hal.ProcessSnapshot{{PID: 1, Name: "WINWORD.EXE", ExePath: `C:\Office\WINWORD.EXE`}}, rules); len(fs) != 0 {
		t.Fatalf("event rules leaked into process evaluation: %+v", fs)
	}
	// A field of another category is a load error.
	if _, err := ParseSigma([]byte("title: x\nlogsource: {category: dns_query}\ndetection: {s: {CommandLine: a}, condition: s}")); err == nil {
		t.Fatal("CommandLine is not a dns_query field")
	}
}
