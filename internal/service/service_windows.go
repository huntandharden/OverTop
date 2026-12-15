//go:build windows

package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/engine"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	ServiceName        = "OverTopService"
	ServiceDisplayName = "OverTop Background Resource Governor"
	ServiceDescription = "Optional background resource governor, spike recorder, and Rescue Core watchdog for OverTop."
	taskMgrIFEOKey     = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe`
)

type winServiceHandler struct {
	eng *engine.Engine
}

func (h *winServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := h.eng.Start(ctx, true); err != nil {
		return false, 1
	}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for req := range r {
		switch req.Cmd {
		case svc.Interrogate:
			changes <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			h.eng.Stop()
			return false, 0
		}
	}
	h.eng.Stop()
	return false, 0
}

// RunHost runs Engine either under Windows Service Control Manager or as a foreground console daemon.
func RunHost(eng *engine.Engine) error {
	inService, err := svc.IsWindowsService()
	if err == nil && inService {
		return svc.Run(ServiceName, &winServiceHandler{eng: eng})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := eng.Start(ctx, true); err != nil {
		return err
	}
	defer eng.Stop()
	select {}
}

func Install(otopExePath string) error {
	if otopExePath == "" {
		var err error
		otopExePath, err = os.Executable()
		if err != nil {
			return err
		}
	}
	otopExePath, _ = filepath.Abs(otopExePath)

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (run as Administrator to install optional service): %w", err)
	}
	defer m.Disconnect()

	if existing, err := m.OpenService(ServiceName); err == nil {
		existing.Close()
		return fmt.Errorf("service %s is already installed", ServiceName)
	}

	// The service runs as LocalSystem: never register a binary from a location a
	// standard user can write (portable folder, Downloads). Copy it into the
	// admin-only Program Files tree and register that copy.
	otopExePath, err = installIntoProgramFiles(otopExePath)
	if err != nil {
		return err
	}

	s, err := m.CreateService(
		ServiceName,
		otopExePath,
		mgr.Config{
			DisplayName: ServiceDisplayName,
			Description: ServiceDescription,
			StartType:   mgr.StartAutomatic,
		},
		"service", "run",
	)
	if err != nil {
		return fmt.Errorf("CreateService: %w", err)
	}
	defer s.Close()
	return s.Start()
}

func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (run as Administrator to uninstall service): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("service %s is not installed", ServiceName)
	}
	defer s.Close()

	_, _ = s.Control(svc.Stop)
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		st, qErr := s.Query()
		if qErr != nil || st.State == svc.Stopped {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return s.Delete()
}

func Status() (installed bool, state string) {
	m, err := mgr.Connect()
	if err != nil {
		// Standard user fallback via read-only registry check
		k, rErr := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+ServiceName, registry.QUERY_VALUE)
		if rErr != nil {
			return false, "not_installed"
		}
		k.Close()
		return true, "installed"
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return false, "not_installed"
	}
	defer s.Close()

	st, err := s.Query()
	if err != nil {
		return true, "unknown"
	}
	if st.State == svc.Running {
		return true, "running"
	}
	return true, "stopped"
}

// SetTaskManagerReplacement toggles optional Windows Ctrl+Shift+Esc (taskmgr.exe IFEO) redirection to overtop.exe.
func SetTaskManagerReplacement(enable bool, overtopGuiExe string) error {
	if !enable {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, taskMgrIFEOKey, registry.SET_VALUE)
		if err != nil {
			return nil
		}
		defer k.Close()
		_ = k.DeleteValue("Debugger")
		return nil
	}

	if overtopGuiExe == "" {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		overtopGuiExe = filepath.Join(filepath.Dir(self), "overtop.exe")
	}
	overtopGuiExe, _ = filepath.Abs(overtopGuiExe)
	if _, err := os.Stat(overtopGuiExe); err != nil {
		return fmt.Errorf("overtop GUI binary not found at %s", overtopGuiExe)
	}
	// IFEO launches this binary for every user who starts Task Manager, so it
	// must also come from the protected directory.
	var err error
	if overtopGuiExe, err = installIntoProgramFiles(overtopGuiExe); err != nil {
		return err
	}

	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, taskMgrIFEOKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open IFEO registry key (run as Administrator): %w", err)
	}
	defer k.Close()
	return k.SetStringValue("Debugger", fmt.Sprintf(`"%s"`, overtopGuiExe))
}

func TaskManagerReplacementStatus() (enabled bool, target string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, taskMgrIFEOKey, registry.QUERY_VALUE)
	if err != nil {
		return false, ""
	}
	defer k.Close()
	val, _, err := k.GetStringValue("Debugger")
	if err != nil || strings.TrimSpace(val) == "" {
		return false, ""
	}
	return true, val
}

// installIntoProgramFiles copies exe into %ProgramFiles%\OverTop (resolved via the
// known-folder API, not the caller-controlled environment) and returns the new path.
func installIntoProgramFiles(exe string) (string, error) {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", fmt.Errorf("resolve Program Files: %w", err)
	}
	return copyProtected(exe, filepath.Join(pf, "OverTop"), filepath.Base(exe))
}
