package dump

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOutputPathIsSanitized(t *testing.T) {
	at := time.Date(2026, 12, 15, 1, 2, 3, 0, time.UTC)
	p := OutputPath("/d", `C:\x\..\evil name;rm -rf.exe`, 42, Mini, at)
	if filepath.Dir(p) != filepath.Clean("/d") || strings.ContainsAny(filepath.Base(p), `\;" `) {
		t.Fatalf("unsafe path %q", p)
	}
	if !strings.HasSuffix(p, "-42-20261215T010203Z-mini.dmp") {
		t.Fatalf("bad name %q", p)
	}
	if got := OutputPath("/d", "", 1, Full, at); !strings.Contains(got, "process-1-") {
		t.Fatalf("empty name: %q", got)
	}
}

func TestSensitive(t *testing.T) {
	for n, want := range map[string]bool{"lsass.exe": true, `C:\Windows\System32\LSASS.EXE`: true, "notepad.exe": false, "": false} {
		if Sensitive(n) != want {
			t.Errorf("Sensitive(%q) != %v", n, want)
		}
	}
}

func TestWriteRejectsBadInput(t *testing.T) {
	d := t.TempDir()
	if _, _, err := Write(d, 4, "System", Mini); err == nil {
		t.Fatal("PID 4 must be refused")
	}
	if _, _, err := Write(d, 100, "x", Kind("weird")); err == nil {
		t.Fatal("unknown kind must be refused")
	}
}

func TestFailedDumpLeavesNoFile(t *testing.T) {
	d := t.TempDir()
	_, _, err := Write(d, 99999, "ghost", Mini) // unsupported on non-Windows, failing open on Windows
	if err == nil {
		t.Skip("dump unexpectedly succeeded")
	}
	if ents, _ := os.ReadDir(d); len(ents) != 0 {
		t.Fatalf("partial file left behind: %v", ents)
	}
}

func TestExplainNamesTheRealCause(t *testing.T) {
	has := func(d Diagnosis, sub string) bool {
		Explain(&d)
		return strings.Contains(strings.Join(d.Causes, "|"), sub)
	}
	if !has(Diagnosis{Code: 5, Elevated: false}, "not running elevated") {
		t.Error("unelevated access denied must say so")
	}
	if !has(Diagnosis{Code: 5, Elevated: true, DebugPriv: false}, "SeDebugPrivilege") {
		t.Error("elevated without SeDebug must say so")
	}
	if !has(Diagnosis{Code: 5, Elevated: true, DebugPriv: true, Protection: "PPL", LSAPPL: true}, "protected process (PPL)") {
		t.Error("PPL target must be named")
	}
	if !has(Diagnosis{Code: 5, Elevated: true, DebugPriv: true}, "Attack Surface Reduction") {
		t.Error("ASR/EDR must be listed as a possible cause")
	}
	if !has(Diagnosis{Code: 0x8007012B}, "could not be read") { // HRESULT for ERROR_PARTIAL_COPY
		t.Error("HRESULT partial copy must be recognised")
	}
	d := &Diagnosis{Stage: "OpenProcess", Code: 5, CodeText: "Access is denied.", Protection: "unknown"}
	Explain(d)
	if msg := d.Error(); !strings.Contains(msg, "0x5") || !strings.Contains(msg, "Access is denied.") {
		t.Errorf("error text lacks the exact code: %s", msg)
	}
}
