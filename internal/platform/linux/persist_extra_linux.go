package linux

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/huntandharden/OverTop/internal/hal"
)

// fsRoot is prepended to every absolute path read by the extra persistence
// collectors. It is "" in production and a temp dir in tests.
var fsRoot = ""

func rooted(p string) string { return filepath.Join(fsRoot, p) }

// extraStartupItems reports persistence points beyond XDG autostart: user systemd
// units, /etc/ld.so.preload, /etc/rc.local and /etc/profile.d scripts. Read-only:
// IDs start with "PERSIST:" so SetStartupItemEnabled rejects them.
func extraStartupItems() []hal.StartupItem {
	var out []hal.StartupItem
	add := func(path, name, cmd, scope string) {
		out = append(out, hal.StartupItem{ID: "PERSIST:" + path, Name: name, Command: cmd,
			Location: filepath.Dir(path), Scope: scope, Enabled: true})
	}
	// Any entry in ld.so.preload injects a library into every dynamically linked process.
	if b, err := os.ReadFile(rooted("/etc/ld.so.preload")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				add("/etc/ld.so.preload", "ld.so.preload", l, "system")
			}
		}
	}
	if b, err := os.ReadFile(rooted("/etc/rc.local")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") || l == "exit 0" {
				continue
			}
			add("/etc/rc.local", "rc.local", l, "system")
		}
	}
	if m, _ := filepath.Glob(rooted("/etc/profile.d/*.sh")); m != nil {
		for _, f := range m {
			add(strings.TrimPrefix(f, fsRoot), filepath.Base(f), f, "system")
		}
	}
	// User-level systemd units (per-user persistence without root).
	var userUnitDirs []string
	if m, _ := filepath.Glob(rooted("/home/*/.config/systemd/user")); m != nil {
		userUnitDirs = append(userUnitDirs, m...)
	}
	userUnitDirs = append(userUnitDirs, rooted("/root/.config/systemd/user"))
	for _, d := range userUnitDirs {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".service") {
				continue
			}
			full := filepath.Join(d, e.Name())
			kv := readKeyValues(full)
			add(strings.TrimPrefix(full, fsRoot), e.Name(), kv["ExecStart"], "user")
		}
	}
	return out
}

// extraScheduledTasks reports systemd timers and per-user crontabs.
func extraScheduledTasks() []hal.ScheduledTask {
	var out []hal.ScheduledTask
	for _, dir := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		m, _ := filepath.Glob(rooted(dir + "/*.timer"))
		for _, f := range m {
			kv := readKeyValues(f)
			trig := firstNonEmpty(kv["OnCalendar"], firstNonEmpty(kv["OnBootSec"], kv["OnUnitActiveSec"]))
			unit := firstNonEmpty(kv["Unit"], strings.TrimSuffix(filepath.Base(f), ".timer")+".service")
			out = append(out, hal.ScheduledTask{Name: filepath.Base(f), Path: strings.TrimPrefix(f, fsRoot),
				Trigger: trig, Command: unit, Enabled: true})
		}
	}
	for _, pat := range []string{"/var/spool/cron/crontabs/*", "/var/spool/cron/*"} {
		m, _ := filepath.Glob(rooted(pat))
		for _, f := range m {
			if fi, err := os.Stat(f); err != nil || fi.IsDir() {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			for i, l := range strings.Split(string(b), "\n") {
				if t, ok := parseUserCronLine(l, filepath.Base(f)); ok {
					t.Name = filepath.Base(f)
					t.Path = strings.TrimPrefix(f, fsRoot) + ":" + strconv.Itoa(i+1)
					out = append(out, t)
				}
			}
		}
	}
	return out
}

// parseUserCronLine parses a per-user crontab line "m h dom mon dow command" (no user field).
func parseUserCronLine(line, user string) (hal.ScheduledTask, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return hal.ScheduledTask{}, false
	}
	f := strings.Fields(line)
	if strings.Contains(f[0], "=") {
		return hal.ScheduledTask{}, false
	}
	if strings.HasPrefix(f[0], "@") && len(f) >= 2 {
		return hal.ScheduledTask{Author: user, Trigger: f[0], Command: strings.Join(f[1:], " "), Enabled: true}, true
	}
	if len(f) >= 6 {
		return hal.ScheduledTask{Author: user, Trigger: strings.Join(f[:5], " "), Command: strings.Join(f[5:], " "), Enabled: true}, true
	}
	return hal.ScheduledTask{}, false
}
