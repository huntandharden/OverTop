//go:build darwin

package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/huntandharden/OverTop/internal/engine"
)

const (
	DaemonLabel     = "com.overtop.daemon"
	DaemonPlistPath = "/Library/LaunchDaemons/com.overtop.daemon.plist"
)

func RunHost(eng *engine.Engine) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := eng.Start(ctx, true); err != nil {
		return err
	}
	defer eng.Stop()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	return nil
}

func Install(otopExePath string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("run with sudo to install optional macOS LaunchDaemon (%s)", DaemonPlistPath)
	}
	if otopExePath == "" {
		var err error
		otopExePath, err = os.Executable()
		if err != nil {
			return err
		}
	}
	otopExePath, _ = filepath.Abs(otopExePath)
	// The daemon runs as root: install the binary into a root-owned directory
	// instead of running it from wherever the user unpacked it.
	_ = os.MkdirAll("/Library/Application Support/OverTop", 0o755)
	binDir := "/Library/Application Support/OverTop/bin"
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return err
	}
	if err := os.Chown(binDir, 0, 0); err != nil {
		return err
	}
	if err := os.Chmod(binDir, 0o755); err != nil {
		return err
	}
	otopExePath, err := copyProtected(otopExePath, binDir, "otop")
	if err != nil {
		return err
	}
	if err := os.Chown(otopExePath, 0, 0); err != nil {
		return err
	}

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>service</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardErrorPath</key>
  <string>/Library/Application Support/OverTop/daemon.log</string>
</dict>
</plist>
`, DaemonLabel, otopExePath)

	if err := os.WriteFile(DaemonPlistPath, []byte(plist), 0o644); err != nil {
		return err
	}
	_ = exec.Command("/bin/launchctl", "bootout", "system", DaemonPlistPath).Run()
	return exec.Command("/bin/launchctl", "bootstrap", "system", DaemonPlistPath).Run()
}

func Uninstall() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("run with sudo to uninstall LaunchDaemon (%s)", DaemonPlistPath)
	}
	_ = exec.Command("/bin/launchctl", "bootout", "system", DaemonPlistPath).Run()
	if err := os.Remove(DaemonPlistPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func Status() (installed bool, state string) {
	if _, err := os.Stat(DaemonPlistPath); err != nil {
		return false, "not_installed"
	}
	if exec.Command("/bin/launchctl", "print", "system/"+DaemonLabel).Run() == nil {
		return true, "running"
	}
	return true, "stopped"
}

func SetTaskManagerReplacement(_ bool, _ string) error {
	return fmt.Errorf("Windows Task Manager IFEO replacement applies only on Windows; on macOS use OverTop.app hotkey / Menu Bar")
}

func TaskManagerReplacementStatus() (enabled bool, target string) {
	return false, ""
}
