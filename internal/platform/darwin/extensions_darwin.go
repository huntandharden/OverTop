//go:build darwin

package darwin

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/huntandharden/OverTop/internal/hal"
)

func (p *Provider) ListStartupItems(ctx context.Context) ([]hal.StartupItem, error) {
	home, _ := os.UserHomeDir()
	dirs := []struct {
		dir   string
		scope string
	}{
		{filepath.Join(home, "Library/LaunchAgents"), "user"},
		{"/Library/LaunchAgents", "system"},
	}

	var out []hal.StartupItem
	for _, src := range dirs {
		entries, err := os.ReadDir(src.dir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".plist") {
				continue
			}
			full := filepath.Join(src.dir, ent.Name())
			kv, bools := parseSimplePlist(full)
			label := kv["Label"]
			if label == "" {
				label = strings.TrimSuffix(ent.Name(), ".plist")
			}
			cmd := kv["Program"]
			if cmd == "" {
				cmd = kv["ProgramArguments"]
			}
			disabled := bools["Disabled"]
			out = append(out, hal.StartupItem{
				ID:       full,
				Name:     label,
				Command:  cmd,
				Location: src.dir,
				Scope:    src.scope,
				Enabled:  !disabled,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (p *Provider) SetStartupItemEnabled(id string, enabled bool) error {
	if !strings.HasSuffix(id, ".plist") {
		return fmt.Errorf("invalid macOS LaunchAgent plist path %q", id)
	}
	raw, err := os.ReadFile(id)
	if err != nil {
		return err
	}
	content := string(raw)
	if enabled {
		content = strings.ReplaceAll(content, "<key>Disabled</key>\n\t<true/>", "<key>Disabled</key>\n\t<false/>")
		content = strings.ReplaceAll(content, "<key>Disabled</key><true/>", "<key>Disabled</key><false/>")
	} else {
		if strings.Contains(content, "<key>Disabled</key>") {
			content = strings.ReplaceAll(content, "<key>Disabled</key>\n\t<false/>", "<key>Disabled</key>\n\t<true/>")
			content = strings.ReplaceAll(content, "<key>Disabled</key><false/>", "<key>Disabled</key><true/>")
		} else if idx := strings.LastIndex(content, "</dict>"); idx != -1 {
			content = content[:idx] + "\t<key>Disabled</key>\n\t<true/>\n" + content[idx:]
		}
	}
	if err := os.WriteFile(id, []byte(content), 0o644); err != nil {
		return err
	}
	action := "unload"
	if enabled {
		action = "load"
	}
	_ = exec.Command("/bin/launchctl", action, "-w", id).Run()
	return nil
}

func (p *Provider) ListServices(ctx context.Context) ([]hal.ServiceItem, error) {
	procs, _ := p.ListProcesses(ctx)
	procByPath := make(map[string]uint32, len(procs))
	procByName := make(map[string]uint32, len(procs))
	for _, pr := range procs {
		if pr.ExePath != "" {
			procByPath[pr.ExePath] = pr.PID
		}
		procByName[pr.Name] = pr.PID
	}

	home, _ := os.UserHomeDir()
	dirs := []string{
		"/Library/LaunchDaemons",
		"/Library/LaunchAgents",
		filepath.Join(home, "Library/LaunchAgents"),
		"/System/Library/LaunchDaemons",
	}

	seen := make(map[string]bool)
	var out []hal.ServiceItem

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".plist") {
				continue
			}
			full := filepath.Join(dir, ent.Name())
			kv, bools := parseSimplePlist(full)
			label := kv["Label"]
			if label == "" {
				label = strings.TrimSuffix(ent.Name(), ".plist")
			}
			if seen[label] {
				continue
			}
			seen[label] = true

			bin := kv["Program"]
			if bin == "" {
				if fields := strings.Fields(kv["ProgramArguments"]); len(fields) > 0 {
					bin = fields[0]
				}
			}
			pid := procByPath[bin]
			if pid == 0 && bin != "" {
				pid = procByName[filepath.Base(bin)]
			}
			state := "stopped"
			if pid > 0 {
				state = "running"
			}
			startType := "manual"
			if bools["Disabled"] {
				startType = "disabled"
			} else if bools["RunAtLoad"] || bools["KeepAlive"] {
				startType = "auto"
			}
			out = append(out, hal.ServiceItem{
				Name:        label,
				DisplayName: label,
				State:       state,
				StartType:   startType,
				PID:         pid,
				BinaryPath:  bin,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].State != out[j].State {
			return out[i].State == "running"
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (p *Provider) ControlService(name string, action string) error {
	uid := os.Getuid()
	targets := []string{
		fmt.Sprintf("gui/%d/%s", uid, name),
		fmt.Sprintf("system/%s", name),
	}

	switch strings.ToLower(action) {
	case "start":
		for _, t := range targets {
			if exec.Command("/bin/launchctl", "kickstart", "-k", t).Run() == nil {
				return nil
			}
		}
		return exec.Command("/bin/launchctl", "start", name).Run()
	case "stop":
		return exec.Command("/bin/launchctl", "stop", name).Run()
	case "restart":
		_ = exec.Command("/bin/launchctl", "stop", name).Run()
		return exec.Command("/bin/launchctl", "start", name).Run()
	default:
		return fmt.Errorf("unsupported service action %q", action)
	}
}

func (p *Provider) ListInstalledApps(ctx context.Context) ([]hal.InstalledApp, error) {
	home, _ := os.UserHomeDir()
	roots := []string{"/Applications", filepath.Join(home, "Applications")}

	var out []hal.InstalledApp
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !strings.HasSuffix(ent.Name(), ".app") {
				continue
			}
			bundlePath := filepath.Join(root, ent.Name())
			plistPath := filepath.Join(bundlePath, "Contents", "Info.plist")
			kv, _ := parseSimplePlist(plistPath)

			name := kv["CFBundleDisplayName"]
			if name == "" {
				name = kv["CFBundleName"]
			}
			if name == "" {
				name = strings.TrimSuffix(ent.Name(), ".app")
			}
			ver := kv["CFBundleShortVersionString"]
			if ver == "" {
				ver = kv["CFBundleVersion"]
			}
			bundleID := kv["CFBundleIdentifier"]
			if bundleID == "" {
				bundleID = bundlePath
			}

			out = append(out, hal.InstalledApp{
				ID:              bundleID,
				Name:            name,
				Version:         ver,
				Publisher:       bundleID,
				InstallLocation: bundlePath,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

// parseSimplePlist parses XML Apple Property Lists without any external dependencies.
func parseSimplePlist(path string) (map[string]string, map[string]bool) {
	strs := make(map[string]string)
	bools := make(map[string]bool)

	f, err := os.Open(path)
	if err != nil {
		return strs, bools
	}
	defer f.Close()

	dec := xml.NewDecoder(f)
	var currentKey string
	var inArray bool
	var arrItems []string

	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				break
			}
			break
		}
		switch se := tok.(type) {
		case xml.StartElement:
			switch se.Name.Local {
			case "key":
				var k string
				if dec.DecodeElement(&k, &se) == nil {
					currentKey = strings.TrimSpace(k)
				}
			case "string":
				var val string
				if dec.DecodeElement(&val, &se) == nil {
					if inArray {
						arrItems = append(arrItems, strings.TrimSpace(val))
					} else if currentKey != "" {
						strs[currentKey] = strings.TrimSpace(val)
						currentKey = ""
					}
				}
			case "array":
				if currentKey != "" {
					inArray = true
					arrItems = nil
				}
			case "true":
				if currentKey != "" {
					bools[currentKey] = true
					currentKey = ""
				}
			case "false":
				if currentKey != "" {
					bools[currentKey] = false
					currentKey = ""
				}
			}
		case xml.EndElement:
			if se.Name.Local == "array" && inArray {
				if currentKey != "" && len(arrItems) > 0 {
					strs[currentKey] = strings.Join(arrItems, " ")
				}
				inArray = false
				currentKey = ""
			}
		}
	}
	return strs, bools
}
