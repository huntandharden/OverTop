//go:build !windows

package engine

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

func serveLocalIPC(ctx context.Context, sockPath string, handler func(IPCRequest) IPCResponse) error {
	_ = os.MkdirAll(filepath.Dir(sockPath), 0o755)
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return err
	}
	_ = os.Chmod(sockPath, 0o600)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		go handleIPCConn(conn, handler) // socket is 0600: only the owning uid (or root) can connect
	}
}

func dialLocalIPC(sockPath string, timeout time.Duration) (io.ReadWriteCloser, error) {
	return net.DialTimeout("unix", sockPath, timeout)
}
