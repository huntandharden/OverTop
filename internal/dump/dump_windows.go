//go:build windows

package dump

// UNVERIFIED on a real Windows host: written against the documented dbghelp API and
// cross-compiled/vetted only.

import (
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	dbghelp      = windows.NewLazySystemDLL("dbghelp.dll")
	procMiniDump = dbghelp.NewProc("MiniDumpWriteDump")
)

const (
	miniDumpWithDataSegs        = 0x00000001
	miniDumpWithFullMemory      = 0x00000002
	miniDumpWithHandleData      = 0x00000004
	miniDumpWithUnloadedModules = 0x00000020
	miniDumpWithFullMemoryInfo  = 0x00000800
	miniDumpWithThreadInfo      = 0x00001000
)

// enableDebugPrivilege turns on SeDebugPrivilege when the token holds it (elevated
// administrators) and reports whether it is now enabled. Without it only processes of the
// same account can be opened.
func enableDebugPrivilege() bool {
	var tok windows.Token
	if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok) != nil {
		return false
	}
	defer tok.Close()
	var luid windows.LUID
	name, _ := windows.UTF16PtrFromString("SeDebugPrivilege")
	if windows.LookupPrivilegeValue(nil, name, &luid) != nil {
		return false
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	// AdjustTokenPrivileges succeeds even when the privilege is not held; the last error
	// ERROR_NOT_ALL_ASSIGNED (1300) tells the truth.
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		return false
	}
	return windows.GetLastError() != windows.ERROR_NOT_ALL_ASSIGNED
}

func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// protectionOf reads the target's protection level via NtQueryInformationProcess
// (ProcessProtectionInformation = 61) on a limited-rights handle; "unknown" if it cannot.
func protectionOf(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "unknown"
	}
	defer windows.CloseHandle(h)
	var level byte
	var retLen uint32
	if windows.NtQueryInformationProcess(h, 61, unsafe.Pointer(&level), 1, &retLen) != nil {
		return "unknown"
	}
	switch level & 0x7 { // PS_PROTECTED_TYPE: 0 none, 1 PPL, 2 PP
	case 0:
		return "none"
	case 1:
		return "PPL"
	default:
		return "PP"
	}
}

func lsaPPLConfigured() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Lsa`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("RunAsPPL")
	return err == nil && v != 0
}

func diagnose(stage string, pid uint32, err error, debug bool) error {
	d := &Diagnosis{Stage: stage, Elevated: elevated(), DebugPriv: debug, Protection: protectionOf(pid), LSAPPL: lsaPPLConfigured()}
	if en, ok := err.(syscall.Errno); ok {
		d.Code = uint32(en)
	}
	d.CodeText = err.Error()
	Explain(d)
	return d
}

func writeDump(f *os.File, pid uint32, kind Kind) error {
	debug := enableDebugPrivilege()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return diagnose("OpenProcess", pid, err, debug)
	}
	defer windows.CloseHandle(h)
	flags := uintptr(miniDumpWithDataSegs | miniDumpWithHandleData | miniDumpWithUnloadedModules | miniDumpWithFullMemoryInfo | miniDumpWithThreadInfo)
	if kind == Full {
		flags = miniDumpWithFullMemory | miniDumpWithHandleData | miniDumpWithUnloadedModules | miniDumpWithFullMemoryInfo | miniDumpWithThreadInfo
	}
	r, _, callErr := procMiniDump.Call(uintptr(h), uintptr(pid), f.Fd(), flags, 0, 0, 0)
	if r == 0 {
		// MiniDumpWriteDump reports an HRESULT (e.g. 0x8007012B); keep it whole.
		d := diagnose("MiniDumpWriteDump", pid, callErr, debug)
		if en, ok := callErr.(syscall.Errno); ok {
			d.(*Diagnosis).Code = uint32(en)
			Explain(d.(*Diagnosis))
		}
		return d
	}
	return nil
}
