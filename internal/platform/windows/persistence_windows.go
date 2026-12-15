package windows

import (
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/huntandharden/OverTop/internal/hal"
)

// extraPersistence reports Autoruns-style persistence points beyond Run keys and the Startup
// folder: RunOnce, Image File Execution Options debuggers, AppInit_DLLs, Winlogon Shell and
// Userinit, LSA package lists and BootExecute. Items are read-only (IDs start with "PERSIST:",
// which SetStartupItemEnabled rejects). Multi-value points report only deviations from the
// Windows defaults. WMI event subscriptions and COM hijacks are NOT covered yet.
//
// UNVERIFIED on a live Windows host: written against documented registry locations and
// cross-compiled only.
func extraPersistence() []hal.StartupItem {
	var out []hal.StartupItem
	add := func(id, name, cmd, loc, scope string) {
		out = append(out, hal.StartupItem{ID: "PERSIST:" + id, Name: name, Command: cmd, Location: loc, Scope: scope, Enabled: true})
	}

	// RunOnce
	for _, src := range []struct {
		root  registry.Key
		hive  string
		scope string
	}{{registry.CURRENT_USER, "HKCU", "user"}, {registry.LOCAL_MACHINE, "HKLM", "system"}} {
		const path = `Software\Microsoft\Windows\CurrentVersion\RunOnce`
		if k, err := registry.OpenKey(src.root, path, registry.QUERY_VALUE); err == nil {
			names, _ := k.ReadValueNames(-1)
			for _, n := range names {
				if v, _, err := k.GetStringValue(n); err == nil {
					add(src.hive+"_RUNONCE:"+n, n, v, src.hive+`\`+path, src.scope)
				}
			}
			k.Close()
		}
	}

	// Image File Execution Options: any Debugger value hijacks that executable's launch.
	const ifeo = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, ifeo, registry.ENUMERATE_SUB_KEYS); err == nil {
		subs, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, s := range subs {
			if sk, err := registry.OpenKey(registry.LOCAL_MACHINE, ifeo+`\`+s, registry.QUERY_VALUE); err == nil {
				if dbg, _, err := sk.GetStringValue("Debugger"); err == nil && strings.TrimSpace(dbg) != "" {
					add("IFEO:"+s, s+" (IFEO debugger)", dbg, `HKLM\`+ifeo+`\`+s, "system")
				}
				sk.Close()
			}
		}
	}

	// AppInit_DLLs: loaded into every process that loads user32.dll.
	for _, path := range []string{`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`, `SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows`} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE); err == nil {
			if v, _, err := k.GetStringValue("AppInit_DLLs"); err == nil && strings.TrimSpace(v) != "" {
				add("APPINIT:"+path, "AppInit_DLLs", v, `HKLM\`+path, "system")
			}
			k.Close()
		}
	}

	// Winlogon Shell / Userinit: report when they differ from the defaults.
	const winlogon = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, winlogon, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetStringValue("Shell"); err == nil && !strings.EqualFold(strings.TrimSpace(v), "explorer.exe") {
			add("WINLOGON:Shell", "Winlogon Shell", v, `HKLM\`+winlogon, "system")
		}
		if v, _, err := k.GetStringValue("Userinit"); err == nil && len(hal.UnknownEntries(strings.Split(v, ","), `C:\Windows\system32\userinit.exe`)) > 0 {
			add("WINLOGON:Userinit", "Winlogon Userinit", v, `HKLM\`+winlogon, "system")
		}
		k.Close()
	}

	// LSA package lists: only entries outside the Windows defaults.
	const lsa = `SYSTEM\CurrentControlSet\Control\Lsa`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, lsa, registry.QUERY_VALUE); err == nil {
		for name, known := range map[string][]string{
			"Authentication Packages": {"msv1_0"},
			"Security Packages":       {"kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", `""`},
			"Notification Packages":   {"scecli", "rassfm"},
		} {
			if vals, _, err := k.GetStringsValue(name); err == nil {
				if odd := hal.UnknownEntries(vals, known...); len(odd) > 0 {
					add("LSA:"+name, "LSA "+name, strings.Join(odd, ", "), `HKLM\`+lsa, "system")
				}
			}
		}
		k.Close()
	}

	// BootExecute (runs before Windows starts); default is "autocheck autochk *".
	const sm = `SYSTEM\CurrentControlSet\Control\Session Manager`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, sm, registry.QUERY_VALUE); err == nil {
		if vals, _, err := k.GetStringsValue("BootExecute"); err == nil {
			if odd := hal.UnknownEntries(vals, "autocheck autochk *"); len(odd) > 0 {
				add("BOOTEXEC", "BootExecute", strings.Join(odd, ", "), `HKLM\`+sm, "system")
			}
		}
		k.Close()
	}
	return out
}
