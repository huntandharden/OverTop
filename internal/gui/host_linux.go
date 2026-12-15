package gui

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

// Keep the server bound to loopback. The browser launcher only sees the path
// of a private temporary file, not the session URL in its command line.
func OpenNativeWindow(_, url, _ string, _ bool) error {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return fmt.Errorf("desktop unavailable, run ./overtop --preview-port 8765 in a private terminal for local access")
	}
	file, err := os.CreateTemp("", "overtop-*.html")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = fmt.Fprintf(file, `<!doctype html><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0; url=%s">`, url)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(done)
	cmd := exec.Command("xdg-open", file.Name())
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("xdg-open: %w", err)
	}
	result := make(chan error, 1)
	go func() { result <- cmd.Wait() }()
	fmt.Println("OverTop · local browser session · Ctrl+C to stop")
	select {
	case err := <-result:
		if err != nil {
			return fmt.Errorf("browser launch failed: %w", err)
		}
		<-done
	case <-done:
	}
	return nil
}
