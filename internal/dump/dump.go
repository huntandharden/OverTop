// Package dump writes process memory dumps for incident response (the equivalent of Task
// Manager's "Create dump file"). Dumps contain everything the process held in memory,
// including credentials and keys, so callers must audit-log every dump and keep the output
// in a protected directory. OverTop adds no privilege gate of its own: the operating
// system decides which processes the current account may open.
package dump

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ErrUnsupported is returned on platforms without a dump implementation.
var ErrUnsupported = errors.New("process memory dumps are only implemented on Windows")

type Kind string

const (
	Mini Kind = "mini" // stacks, handles, threads, modules; small
	Full Kind = "full" // all process memory; can be gigabytes
)

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Sensitive reports whether the image holds machine-wide secrets (credential store).
// Dumping it is allowed but needs an explicit second confirmation from the caller.
func Sensitive(processName string) bool {
	switch strings.ToLower(filepath.Base(strings.ReplaceAll(processName, `\`, "/"))) {
	case "lsass.exe", "lsass":
		return true
	}
	return false
}

// OutputPath builds <dir>/<name>-<pid>-<UTC time>-<kind>.dmp with a sanitized name.
func OutputPath(dir, processName string, pid uint32, kind Kind, at time.Time) string {
	n := unsafeName.ReplaceAllString(filepath.Base(strings.ReplaceAll(processName, `\`, "/")), "_")
	if n == "" || n == "." {
		n = "process"
	}
	return filepath.Join(dir, fmt.Sprintf("%s-%d-%s-%s.dmp", n, pid, at.UTC().Format("20060102T150405Z"), kind))
}

// Diagnosis explains a failed dump with the exact Windows error and the most likely causes.
// It reports what the operating system said; OverTop never tries to get around a
// protection (no PPL bypass, no driver, no Defender/EDR evasion): a blocked dump is a valid
// result.
type Diagnosis struct {
	Stage      string   `json:"stage"` // OpenProcess | MiniDumpWriteDump
	Code       uint32   `json:"code"`  // Win32 error or HRESULT
	CodeText   string   `json:"code_text"`
	Elevated   bool     `json:"elevated"`
	DebugPriv  bool     `json:"debug_privilege_enabled"`
	Protection string   `json:"protection"` // "none", "PPL", "PP" or "unknown"
	LSAPPL     bool     `json:"lsa_ppl_configured"`
	Causes     []string `json:"likely_causes"`
}

func (d *Diagnosis) Error() string {
	return fmt.Sprintf("%s failed: %s (0x%X). elevated=%v SeDebugPrivilege=%v target-protection=%s. Likely cause: %s",
		d.Stage, d.CodeText, d.Code, d.Elevated, d.DebugPriv, d.Protection, strings.Join(d.Causes, " / "))
}

// Explain fills Causes from the facts gathered at failure time. Pure function: testable
// without Windows. The wording is deliberately hedged: Windows does not say which
// protection refused.
func Explain(d *Diagnosis) {
	const (
		accessDenied = 5
		partialCopy  = 299
		invalidParam = 87
	)
	code := d.Code & 0xFFFF // HRESULT_FROM_WIN32 keeps the Win32 code in the low word
	d.Causes = nil
	add := func(s string) { d.Causes = append(d.Causes, s) }
	switch {
	case code == accessDenied:
		if !d.Elevated {
			add("OverTop is not running elevated (administrator); other accounts' processes cannot be opened")
		} else if !d.DebugPriv {
			add("SeDebugPrivilege is not held or could not be enabled for this token")
		}
		if d.Protection == "PPL" || d.Protection == "PP" {
			add("the target is a protected process (" + d.Protection + "); user-mode dumps are refused by design")
		}
		if d.LSAPPL {
			add("LSA protection (RunAsPPL) is configured on this machine")
		}
		add("Microsoft Defender Attack Surface Reduction rule 'Block credential stealing from LSASS' or another EDR may be denying access (check Defender/ASR event log)")
	case code == partialCopy:
		add("part of the process memory could not be read: typical of a protected process, Credential Guard isolation or a security product blocking ReadProcessMemory")
		add("the process may have exited or changed while being dumped")
	case code == invalidParam:
		add("invalid parameter: the target is probably not dumpable (system pseudo-process or already terminated)")
	default:
		add("see the Windows error text above; no specific protection could be identified")
	}
}

// Write dumps pid into a new file under dir (created 0700, file 0600, never overwritten)
// and returns its path and size.
func Write(dir string, pid uint32, processName string, kind Kind) (string, int64, error) {
	if kind != Mini && kind != Full {
		return "", 0, fmt.Errorf("unknown dump kind %q", kind)
	}
	if pid == 0 || pid == 4 {
		return "", 0, fmt.Errorf("PID %d is a system pseudo-process and cannot be dumped", pid)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, err
	}
	path := OutputPath(dir, processName, pid, kind, time.Now())
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, err
	}
	err = writeDump(f, pid, kind)
	size := int64(0)
	if st, serr := f.Stat(); serr == nil {
		size = st.Size()
	}
	f.Close()
	if err != nil {
		os.Remove(path) // never leave a partial dump behind
		return "", 0, err
	}
	return path, size, nil
}
