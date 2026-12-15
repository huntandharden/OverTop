//go:build windows

package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipeAccessDuplex       = 0x00000003
	fileFlagFirstInstance  = 0x00080000
	pipeTypeByte           = 0x00000000
	pipeReadmodeByte       = 0x00000000
	pipeWait               = 0x00000000
	pipeRejectRemoteClient = 0x00000008
	pipeUnlimitedInstances = 255
)

var (
	modKernel32Pipe         = windows.NewLazySystemDLL("kernel32.dll")
	procCreateNamedPipeW    = modKernel32Pipe.NewProc("CreateNamedPipeW")
	procWaitNamedPipeW      = modKernel32Pipe.NewProc("WaitNamedPipeW")
	procDisconnectNamedPipe = modKernel32Pipe.NewProc("DisconnectNamedPipe")
)

type winPipeConn struct {
	h        windows.Handle
	isServer bool
}

func (c *winPipeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var n uint32
	err := windows.ReadFile(c.h, p, &n, nil)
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

func (c *winPipeConn) Write(p []byte) (int, error) {
	total := 0
	for total < len(p) {
		var n uint32
		if err := windows.WriteFile(c.h, p[total:], &n, nil); err != nil {
			return total + int(n), err
		}
		total += int(n)
	}
	return total, nil
}

func (c *winPipeConn) Close() error {
	if c.h == 0 || c.h == windows.InvalidHandle {
		return nil
	}
	if c.isServer {
		_ = windows.FlushFileBuffers(c.h)
		procDisconnectNamedPipe.Call(uintptr(c.h))
	}
	err := windows.CloseHandle(c.h)
	c.h = 0
	return err
}

func serveLocalIPC(ctx context.Context, pipePath string, handler func(IPCRequest) IPCResponse) error {
	namePtr, err := syscall.UTF16PtrFromString(pipePath)
	if err != nil {
		return err
	}

	// Self-wake helper on context cancellation so blocking ConnectNamedPipe exits cleanly.
	go func() {
		<-ctx.Done()
		if c, err := dialLocalIPC(pipePath, 150*time.Millisecond); err == nil {
			_ = c.Close()
		}
	}()

	sa, isSystem, err := pipeSecurity()
	if err != nil {
		return fmt.Errorf("pipe security descriptor: %w", err)
	}

	first := true
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		// The very first instance must create the name: if another process already
		// owns it (pipe squatting) we fail instead of serving on its pipe.
		openMode := uintptr(pipeAccessDuplex)
		if first {
			openMode |= fileFlagFirstInstance
		}
		r1, _, callErr := procCreateNamedPipeW.Call(
			uintptr(syscallPointer(namePtr)),
			openMode,
			pipeTypeByte|pipeReadmodeByte|pipeWait|pipeRejectRemoteClient,
			pipeUnlimitedInstances,
			65536,
			65536,
			0,
			uintptr(unsafe.Pointer(sa)),
		)
		h := windows.Handle(r1)
		if h == windows.InvalidHandle || h == 0 {
			if first {
				return fmt.Errorf("CreateNamedPipeW(%s): pipe name is taken or access denied (another instance or a squatter?): %w", pipePath, callErr)
			}
			return fmt.Errorf("CreateNamedPipeW(%s): %w", pipePath, callErr)
		}
		first = false

		err := windows.ConnectNamedPipe(h, nil)
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			_ = windows.CloseHandle(h)
			if ctx.Err() != nil {
				return nil
			}
			continue
		}

		if ctx.Err() != nil {
			_ = windows.CloseHandle(h)
			return nil
		}

		// Portable mode: the DACL already limits the pipe to the owning user. As SYSTEM
		// the DACL admits interactive users, so mutating commands need an admin peer.
		trusted := !isSystem || clientIsAdmin(h)
		conn := &winPipeConn{h: h, isServer: true}
		go handleIPCConn(conn, guardIPC(trusted, handler))
	}
}

func dialLocalIPC(pipePath string, timeout time.Duration) (io.ReadWriteCloser, error) {
	namePtr, err := syscall.UTF16PtrFromString(pipePath)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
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
			return &winPipeConn{h: h, isServer: false}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			return nil, err
		}
		procWaitNamedPipeW.Call(uintptr(syscallPointer(namePtr)), 100)
	}
}

var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// pipeSecurity builds the pipe DACL. Running as SYSTEM (service): SYSTEM and
// Administrators full control, interactive users may read/write messages but cannot
// create further pipe instances (FILE_APPEND_DATA is deliberately not granted).
// Otherwise: only the current user and SYSTEM.
func pipeSecurity() (sa *windows.SecurityAttributes, isSystem bool, err error) {
	const rw = "0x120083" // READ_CONTROL|SYNCHRONIZE|FILE_READ_ATTRIBUTES|FILE_READ_DATA|FILE_WRITE_DATA
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, false, err
	}
	sid := user.User.Sid
	isSystem = sid.IsWellKnown(windows.WinLocalSystemSid)
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	if isSystem {
		sddl += "(A;;" + rw + ";;;IU)"
	} else {
		sddl += "(A;;GA;;;" + sid.String() + ")"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, false, err
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, isSystem, nil
}

// clientIsAdmin reports whether the connected client token is in BUILTIN\Administrators.
// Any failure counts as "not admin".
func clientIsAdmin(pipe windows.Handle) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := procImpersonateNamedPipeClient.Call(uintptr(pipe)); r == 0 {
		return false
	}
	defer windows.RevertToSelf()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); err != nil {
		return false
	}
	defer tok.Close()
	admin, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	ok, err := tok.IsMember(admin)
	return err == nil && ok
}
