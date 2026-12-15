//go:build windows

package docker

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32Docker  = windows.NewLazySystemDLL("kernel32.dll")
	procWaitNamedPipeW = modKernel32Docker.NewProc("WaitNamedPipeW")
)

type pipeAddr string

func (p pipeAddr) Network() string { return "npipe" }
func (p pipeAddr) String() string  { return string(p) }

type winNamedPipeNetConn struct {
	h    windows.Handle
	path string
}

func (c *winNamedPipeNetConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	var n uint32
	err := windows.ReadFile(c.h, b, &n, nil)
	if err != nil {
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
			return int(n), io.EOF
		}
		return int(n), err
	}
	if n == 0 {
		return 0, io.EOF
	}
	return int(n), nil
}

func (c *winNamedPipeNetConn) Write(b []byte) (int, error) {
	total := 0
	for total < len(b) {
		var n uint32
		if err := windows.WriteFile(c.h, b[total:], &n, nil); err != nil {
			return total + int(n), err
		}
		total += int(n)
	}
	return total, nil
}

func (c *winNamedPipeNetConn) Close() error {
	if c.h == 0 || c.h == windows.InvalidHandle {
		return nil
	}
	err := windows.CloseHandle(c.h)
	c.h = 0
	return err
}

func (c *winNamedPipeNetConn) LocalAddr() net.Addr                { return pipeAddr(c.path) }
func (c *winNamedPipeNetConn) RemoteAddr() net.Addr               { return pipeAddr(c.path) }
func (c *winNamedPipeNetConn) SetDeadline(_ time.Time) error      { return nil }
func (c *winNamedPipeNetConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *winNamedPipeNetConn) SetWriteDeadline(_ time.Time) error { return nil }

func dialDockerEndpoint(ctx context.Context, endpoint string, timeout time.Duration) (net.Conn, error) {
	if strings.HasPrefix(endpoint, "tcp://") {
		d := net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, "tcp", strings.TrimPrefix(endpoint, "tcp://"))
	}

	namePtr, err := syscall.UTF16PtrFromString(endpoint)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		h, err := windows.CreateFile(
			namePtr,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			0,
			0,
		)
		if err == nil {
			return &winNamedPipeNetConn{h: h, path: endpoint}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			return nil, err
		}
		procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(namePtr)), 100)
	}
}
