package linux

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/huntandharden/OverTop/internal/hal"
)

// ListServices lists systemd service unit files. Unit files are the persistence
// surface (a dropped *.service is what an attacker adds); runtime state is not queried
// because that would require talking to systemd, so State is "unknown".
func (*Provider) ListServices(ctx context.Context) ([]hal.ServiceItem, error) {
	var out []hal.ServiceItem
	seen := map[string]bool{}
	for _, dir := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			n := e.Name()
			if !strings.HasSuffix(n, ".service") || seen[n] {
				continue
			}
			seen[n] = true
			svc := hal.ServiceItem{Name: n, DisplayName: n, State: "unknown", StartType: "manual"}
			if kv := readKeyValues(filepath.Join(dir, n)); kv != nil {
				svc.BinaryPath = firstWord(kv["ExecStart"])
				svc.DisplayName = firstNonEmpty(kv["Description"], n)
			}
			if t, err := os.Readlink(filepath.Join(dir, n)); err == nil && t == "/dev/null" {
				svc.StartType = "disabled" // masked
			}
			out = append(out, svc)
		}
	}
	return out, ctx.Err()
}

// ListStartupItems lists XDG autostart entries (user and system).
func (*Provider) ListStartupItems(ctx context.Context) ([]hal.StartupItem, error) {
	dirs := []struct{ path, scope string }{{"/etc/xdg/autostart", "system"}}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, struct{ path, scope string }{filepath.Join(home, ".config/autostart"), "user"})
	}
	var out []hal.StartupItem
	for _, d := range dirs {
		ents, _ := os.ReadDir(d.path)
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".desktop") {
				continue
			}
			full := filepath.Join(d.path, e.Name())
			kv := readKeyValues(full)
			out = append(out, hal.StartupItem{
				ID: full, Name: firstNonEmpty(kv["Name"], e.Name()), Command: kv["Exec"],
				Location: d.path, Scope: d.scope, Enabled: !strings.EqualFold(kv["Hidden"], "true"),
			})
		}
	}
	out = append(out, extraStartupItems()...)
	return out, ctx.Err()
}

// ListScheduledTasks lists cron jobs from /etc/crontab and /etc/cron.d.
func (*Provider) ListScheduledTasks(ctx context.Context) ([]hal.ScheduledTask, error) {
	files := []string{"/etc/crontab"}
	if m, _ := filepath.Glob("/etc/cron.d/*"); m != nil {
		files = append(files, m...)
	}
	var out []hal.ScheduledTask
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		for n := 1; sc.Scan(); n++ {
			if t, ok := parseCronLine(sc.Text()); ok {
				t.Path = f + ":" + strconv.Itoa(n)
				t.Name = filepath.Base(f)
				out = append(out, t)
			}
		}
		fh.Close()
	}
	out = append(out, extraScheduledTasks()...)
	return out, ctx.Err()
}

// parseCronLine parses a system crontab line "m h dom mon dow user command".
// Environment assignments and comments are not jobs.
func parseCronLine(line string) (hal.ScheduledTask, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return hal.ScheduledTask{}, false
	}
	f := strings.Fields(line)
	if strings.Contains(f[0], "=") {
		return hal.ScheduledTask{}, false
	}
	if strings.HasPrefix(f[0], "@") && len(f) >= 3 {
		return hal.ScheduledTask{Author: f[1], Trigger: f[0], Command: strings.Join(f[2:], " "), Enabled: true}, true
	}
	if len(f) >= 7 {
		return hal.ScheduledTask{Author: f[5], Trigger: strings.Join(f[:5], " "), Command: strings.Join(f[6:], " "), Enabled: true}, true
	}
	return hal.ScheduledTask{}, false
}

// readKeyValues returns the Key=Value pairs of an ini-like file (first occurrence wins).
func readKeyValues(path string) map[string]string {
	fh, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer fh.Close()
	kv := map[string]string{}
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || l[0] == '#' || l[0] == ';' || l[0] == '[' {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			if _, dup := kv[k]; !dup {
				kv[k] = strings.TrimSpace(v)
			}
		}
	}
	return kv
}

func firstWord(s string) string {
	s = strings.TrimLeft(s, "-@+!: ")
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return ""
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
