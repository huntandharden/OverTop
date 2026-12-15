//go:build windows

package windows

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unsafe"

	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type startupRegSource struct {
	prefix       string
	root         registry.Key
	runPath      string
	approvedPath string
	scope        string
}

var winStartupSources = []startupRegSource{
	{
		prefix:       "HKCU_RUN",
		root:         registry.CURRENT_USER,
		runPath:      `Software\Microsoft\Windows\CurrentVersion\Run`,
		approvedPath: `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`,
		scope:        "user",
	},
	{
		prefix:       "HKLM_RUN",
		root:         registry.LOCAL_MACHINE,
		runPath:      `Software\Microsoft\Windows\CurrentVersion\Run`,
		approvedPath: `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`,
		scope:        "system",
	},
	{
		prefix:       "HKLM_WOW_RUN",
		root:         registry.LOCAL_MACHINE,
		runPath:      `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`,
		approvedPath: `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32`,
		scope:        "system",
	},
}

func (p *Provider) ListStartupItems(ctx context.Context) ([]hal.StartupItem, error) {
	var out []hal.StartupItem

	for _, src := range winStartupSources {
		runKey, err := registry.OpenKey(src.root, src.runPath, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		approvedMap := readStartupApprovedMap(src.root, src.approvedPath)
		names, _ := runKey.ReadValueNames(-1)
		for _, valName := range names {
			if valName == "" {
				continue
			}
			cmd, _, err := runKey.GetStringValue(valName)
			if err != nil {
				continue
			}
			enabled := true
			if flagState, exists := approvedMap[strings.ToLower(valName)]; exists {
				enabled = flagState
			}
			out = append(out, hal.StartupItem{
				ID:       src.prefix + ":" + valName,
				Name:     valName,
				Command:  cmd,
				Location: src.prefix + `\` + src.runPath,
				Scope:    src.scope,
				Enabled:  enabled,
			})
		}
		runKey.Close()
	}

	// User Startup Folder shortcuts/binaries
	if appData := os.Getenv("APPDATA"); appData != "" {
		startupFolder := filepath.Join(appData, `Microsoft\Windows\Start Menu\Programs\Startup`)
		approvedFolder := readStartupApprovedMap(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder`)
		if entries, err := os.ReadDir(startupFolder); err == nil {
			for _, ent := range entries {
				if ent.IsDir() || strings.EqualFold(ent.Name(), "desktop.ini") {
					continue
				}
				enabled := true
				if st, ok := approvedFolder[strings.ToLower(ent.Name())]; ok {
					enabled = st
				}
				full := filepath.Join(startupFolder, ent.Name())
				out = append(out, hal.StartupItem{
					ID:       "FOLDER_USER:" + ent.Name(),
					Name:     strings.TrimSuffix(ent.Name(), filepath.Ext(ent.Name())),
					Command:  full,
					Location: startupFolder,
					Scope:    "user",
					Enabled:  enabled,
				})
			}
		}
	}

	out = append(out, extraPersistence()...)

	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func readStartupApprovedMap(root registry.Key, path string) map[string]bool {
	res := make(map[string]bool)
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return res
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	for _, n := range names {
		raw, _, err := k.GetBinaryValue(n)
		if err != nil || len(raw) == 0 {
			continue
		}
		// Windows Task Manager convention: odd first byte (0x03, 0x07) means disabled; even (0x02, 0x06) means enabled.
		res[strings.ToLower(n)] = (raw[0] % 2) == 0
	}
	return res
}

// SetStartupItemEnabled toggles Windows startup entries using the native Explorer StartupApproved
// registry structure so Windows Task Manager and OverTop stay completely synchronized.
func (p *Provider) SetStartupItemEnabled(id string, enabled bool) error {
	parts := strings.SplitN(id, ":", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid startup item ID %q", id)
	}
	prefix, name := parts[0], parts[1]

	var root registry.Key
	var approvedPath string
	switch prefix {
	case "HKCU_RUN":
		root = registry.CURRENT_USER
		approvedPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
	case "HKLM_RUN":
		root = registry.LOCAL_MACHINE
		approvedPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
	case "HKLM_WOW_RUN":
		root = registry.LOCAL_MACHINE
		approvedPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32`
	case "FOLDER_USER":
		root = registry.CURRENT_USER
		approvedPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder`
	default:
		return fmt.Errorf("unsupported startup source %q", prefix)
	}

	k, _, err := registry.CreateKey(root, approvedPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open StartupApproved registry key: %w", err)
	}
	defer k.Close()

	var payload [12]byte
	if enabled {
		payload[0] = 0x02
	} else {
		payload[0] = 0x03
		ft := windows.NsecToFiletime(time.Now().UnixNano())
		*(*uint32)(unsafe.Pointer(&payload[4])) = ft.LowDateTime
		*(*uint32)(unsafe.Pointer(&payload[8])) = ft.HighDateTime
	}
	return k.SetBinaryValue(name, payload[:])
}

func (p *Provider) ListServices(ctx context.Context) ([]hal.ServiceItem, error) {
	scmHandle, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		// Graceful fallback for restricted/sandbox tokens where SCM RPC is denied: read Services registry hive directly.
		return listServicesFromRegistry(), nil
	}
	defer windows.CloseServiceHandle(scmHandle)

	var bytesNeeded, servicesReturned, resumeHandle uint32
	_ = windows.EnumServicesStatusEx(
		scmHandle,
		windows.SC_ENUM_PROCESS_INFO,
		windows.SERVICE_WIN32,
		windows.SERVICE_STATE_ALL,
		nil,
		0,
		&bytesNeeded,
		&servicesReturned,
		&resumeHandle,
		nil,
	)
	if bytesNeeded == 0 {
		return nil, nil
	}

	buf := make([]byte, bytesNeeded+4096)
	resumeHandle = 0
	if err := windows.EnumServicesStatusEx(
		scmHandle,
		windows.SC_ENUM_PROCESS_INFO,
		windows.SERVICE_WIN32,
		windows.SERVICE_STATE_ALL,
		&buf[0],
		uint32(len(buf)),
		&bytesNeeded,
		&servicesReturned,
		&resumeHandle,
		nil,
	); err != nil {
		return nil, fmt.Errorf("EnumServicesStatusEx: %w", err)
	}

	entries := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), int(servicesReturned))
	out := make([]hal.ServiceItem, 0, len(entries))
	for _, e := range entries {
		name := windows.UTF16PtrToString(e.ServiceName)
		disp := windows.UTF16PtrToString(e.DisplayName)
		out = append(out, hal.ServiceItem{
			Name:        name,
			DisplayName: disp,
			State:       mapWinServiceState(e.ServiceStatusProcess.CurrentState),
			StartType:   readServiceStartType(name),
			PID:         e.ServiceStatusProcess.ProcessId,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].State != out[j].State {
			return out[i].State == "running"
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func mapWinServiceState(st uint32) string {
	switch st {
	case windows.SERVICE_RUNNING:
		return "running"
	case windows.SERVICE_PAUSED:
		return "paused"
	case windows.SERVICE_START_PENDING:
		return "starting"
	case windows.SERVICE_STOP_PENDING:
		return "stopping"
	default:
		return "stopped"
	}
}

func readServiceStartType(serviceName string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+serviceName, registry.QUERY_VALUE)
	if err != nil {
		return "manual"
	}
	defer k.Close()
	val, _, err := k.GetIntegerValue("Start")
	if err != nil {
		return "manual"
	}
	switch val {
	case 0, 1, 2:
		return "auto"
	case 3:
		return "manual"
	case 4:
		return "disabled"
	default:
		return "manual"
	}
}

func listServicesFromRegistry() []hal.ServiceItem {
	base, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer base.Close()

	names, _ := base.ReadSubKeyNames(-1)
	var out []hal.ServiceItem
	for _, name := range names {
		sk, err := registry.OpenKey(base, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		svcType, _, err := sk.GetIntegerValue("Type")
		// Win32 user-mode services have Type bitmask 0x10 (OWN_PROCESS) or 0x20 (SHARE_PROCESS)
		if err != nil || (svcType&(0x10|0x20)) == 0 {
			sk.Close()
			continue
		}
		disp, _, _ := sk.GetStringValue("DisplayName")
		if disp == "" || strings.HasPrefix(disp, "@") {
			disp = name
		}
		imgPath, _, _ := sk.GetStringValue("ImagePath")
		sk.Close()

		out = append(out, hal.ServiceItem{
			Name:        name,
			DisplayName: disp,
			State:       "unknown (restricted token)",
			StartType:   readServiceStartType(name),
			BinaryPath:  imgPath,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func (p *Provider) ControlService(name string, action string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (run elevated to manage services): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("open service %s: %w", name, err)
	}
	defer s.Close()

	switch strings.ToLower(action) {
	case "start":
		return s.Start()
	case "stop":
		_, err := s.Control(svc.Stop)
		return err
	case "restart":
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			st, qErr := s.Query()
			if qErr == nil && st.State == svc.Stopped {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		return s.Start()
	default:
		return fmt.Errorf("unsupported service action %q (expected start, stop, restart)", action)
	}
}

func (p *Provider) ListInstalledApps(ctx context.Context) ([]hal.InstalledApp, error) {
	roots := []struct {
		key  registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
	}

	seen := make(map[string]bool)
	var out []hal.InstalledApp

	for _, r := range roots {
		baseKey, err := registry.OpenKey(r.key, r.path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		subkeys, _ := baseKey.ReadSubKeyNames(-1)
		for _, sub := range subkeys {
			sk, err := registry.OpenKey(baseKey, sub, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			sysComp, _, _ := sk.GetIntegerValue("SystemComponent")
			dispName, _, _ := sk.GetStringValue("DisplayName")
			if sysComp == 1 || strings.TrimSpace(dispName) == "" {
				sk.Close()
				continue
			}
			ver, _, _ := sk.GetStringValue("DisplayVersion")
			pub, _, _ := sk.GetStringValue("Publisher")
			loc, _, _ := sk.GetStringValue("InstallLocation")
			uninstall, _, _ := sk.GetStringValue("UninstallString")
			estKB, _, _ := sk.GetIntegerValue("EstimatedSize")
			sk.Close()

			dedupKey := strings.ToLower(dispName + "|" + ver)
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true

			out = append(out, hal.InstalledApp{
				ID:              sub,
				Name:            strings.TrimSpace(dispName),
				Version:         strings.TrimSpace(ver),
				Publisher:       strings.TrimSpace(pub),
				InstallLocation: strings.TrimSpace(loc),
				UninstallCmd:    strings.TrimSpace(uninstall),
				SizeBytes:       estKB * 1024,
			})
		}
		baseKey.Close()
	}

	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}
