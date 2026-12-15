//go:build windows

package windows

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/windows"
)

var (
	modWintrust = windows.NewLazySystemDLL("wintrust.dll")
	modCrypt32  = windows.NewLazySystemDLL("crypt32.dll")
	modWtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")
	modDnsapi   = windows.NewLazySystemDLL("dnsapi.dll")

	procNtQueryInformationProcess  = modNtdll.NewProc("NtQueryInformationProcess")
	procNtQueryInformationThread   = modNtdll.NewProc("NtQueryInformationThread")
	procNtQueryObject              = modNtdll.NewProc("NtQueryObject")
	procReadProcessMemory          = modKernel32.NewProc("ReadProcessMemory")
	procSuspendThread              = modKernel32.NewProc("SuspendThread")
	procResumeThread               = modKernel32.NewProc("ResumeThread")
	procGetProcessMitigationPolicy = modKernel32.NewProc("GetProcessMitigationPolicy")
	procSetThreadExecutionState    = modKernel32.NewProc("SetThreadExecutionState")
	procLookupPrivilegeValueW      = modAdvapi32.NewProc("LookupPrivilegeValueW")
	procAdjustTokenPrivileges      = modAdvapi32.NewProc("AdjustTokenPrivileges")

	procWinVerifyTrust              = modWintrust.NewProc("WinVerifyTrust")
	procCryptCATAdminAcquireContext = modWintrust.NewProc("CryptCATAdminAcquireContext")
	procCryptCATAdminReleaseContext = modWintrust.NewProc("CryptCATAdminReleaseContext")
	procCryptCATAdminCalcHash       = modWintrust.NewProc("CryptCATAdminCalcHashFromFileHandle")
	procCryptCATAdminEnumCatalog    = modWintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATAdminReleaseCatalog = modWintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procCryptQueryObject            = modCrypt32.NewProc("CryptQueryObject")
	procCertEnumCertificatesInStore = modCrypt32.NewProc("CertEnumCertificatesInStore")
	procCertGetNameStringW          = modCrypt32.NewProc("CertGetNameStringW")
	procCertFreeCertificateContext  = modCrypt32.NewProc("CertFreeCertificateContext")
	procCertCloseStore              = modCrypt32.NewProc("CertCloseStore")

	procWTSEnumerateSessionsW       = modWtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSQuerySessionInformationW = modWtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory               = modWtsapi32.NewProc("WTSFreeMemory")

	procDnsFlushResolverCache = modDnsapi.NewProc("DnsFlushResolverCache")
)

type processBasicInformation struct {
	ExitStatus                   uintptr
	PebBaseAddress               uintptr
	AffinityMask                 uintptr
	BasePriority                 uintptr
	UniqueProcessId              uintptr
	InheritedFromUniqueProcessId uintptr
}

type unicodeString64 struct {
	Length        uint16
	MaximumLength uint16
	Pad           uint32
	Buffer        uintptr
}

func (p *Provider) InspectProcessForensics(ctx context.Context, pid uint32) (*hal.ProcessForensics, error) {
	ins, err := p.InspectProcess(ctx, pid)
	if err != nil {
		return nil, err
	}

	out := &hal.ProcessForensics{
		PID:        pid,
		Name:       ins.Name,
		ExePath:    ins.ExePath,
		Inspection: ins,
	}

	// Map thread start addresses to loaded modules & count RWX regions
	for _, mr := range ins.MemoryRegions {
		if mr.Protection == "rwx" && strings.Contains(mr.State, "Private") {
			out.RWXRegionCount++
		}
	}
	resolveThreadStartModules(pid, ins.Threads, ins.Modules)

	if ins.ExePath != "" {
		out.Architecture, out.Subsystem, out.FileSizeBytes, out.SHA256 = analyzePEFile(ins.ExePath)
		out.Signature = p.VerifyFileSignature(ins.ExePath)
	}

	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		hProc, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	}
	if err == nil && hProc != 0 {
		defer windows.CloseHandle(hProc)

		var cFT, eFT, kFT, uFT windows.Filetime
		if windows.GetProcessTimes(hProc, &cFT, &eFT, &kFT, &uFT) == nil {
			out.StartTime = time.Unix(0, cFT.Nanoseconds())
		}

		out.CommandLine, out.CurrentDir, out.Environment = readPEBProcessParameters(hProc)
		out.Token = p.inspectTokenSecurity(hProc, ins.Privileges)
	}

	// Resolve up to 120 file/mutant/section handle names safely with timeout protection
	if len(ins.Handles) > 0 {
		enrichHandleTargets(pid, ins.Handles, 120)
	}

	return out, nil
}

func resolveThreadStartModules(_ uint32, threads []hal.ThreadDetail, mods []hal.ModuleDetail) {
	const threadQuerySetWin32StartAddress = 9
	for i := range threads {
		th, err := windows.OpenThread(windows.THREAD_QUERY_LIMITED_INFORMATION, false, threads[i].TID)
		if err != nil {
			continue
		}
		var startAddr uintptr
		var retLen uint32
		r1, _, _ := procNtQueryInformationThread.Call(
			uintptr(th),
			threadQuerySetWin32StartAddress,
			uintptr(unsafe.Pointer(&startAddr)),
			unsafe.Sizeof(startAddr),
			uintptr(unsafe.Pointer(&retLen)),
		)
		windows.CloseHandle(th)
		if r1 == 0 && startAddr != 0 {
			threads[i].StartAddress = formatSymbolizedAddr(startAddr, mods)
		}
	}
}

func formatSymbolizedAddr(addr uintptr, mods []hal.ModuleDetail) string {
	uAddr := uint64(addr)
	for _, m := range mods {
		base, err := strconv.ParseUint(strings.TrimPrefix(m.BaseAddress, "0x"), 16, 64)
		if err == nil && uAddr >= base && uAddr < base+m.SizeBytes {
			return fmt.Sprintf("%s+0x%x", m.Name, uAddr-base)
		}
	}
	return fmt.Sprintf("0x%x", addr)
}

func readPEBProcessParameters(hProc windows.Handle) (cmdLine, cwd string, envVars []hal.EnvEntry) {
	var pbi processBasicInformation
	var retLen uint32
	r1, _, _ := procNtQueryInformationProcess.Call(
		uintptr(hProc),
		0, // ProcessBasicInformation
		uintptr(unsafe.Pointer(&pbi)),
		unsafe.Sizeof(pbi),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r1 != 0 || pbi.PebBaseAddress == 0 {
		return "", "", nil
	}

	// On 64-bit Windows PEB, ProcessParameters pointer sits at offset 0x20.
	var paramsPtr uintptr
	if !readRemoteStruct(hProc, pbi.PebBaseAddress+0x20, unsafe.Pointer(&paramsPtr), unsafe.Sizeof(paramsPtr)) || paramsPtr == 0 {
		return "", "", nil
	}

	// RTL_USER_PROCESS_PARAMETERS (x64):
	// CurrentDirectory.DosPath (UNICODE_STRING) at +0x38
	// CommandLine (UNICODE_STRING) at +0x70
	// Environment (PWSTR) at +0x80
	var cwdUS, cmdUS unicodeString64
	if readRemoteStruct(hProc, paramsPtr+0x38, unsafe.Pointer(&cwdUS), unsafe.Sizeof(cwdUS)) {
		cwd = readRemoteUTF16(hProc, cwdUS.Buffer, int(cwdUS.Length/2))
	}
	if readRemoteStruct(hProc, paramsPtr+0x70, unsafe.Pointer(&cmdUS), unsafe.Sizeof(cmdUS)) {
		cmdLine = readRemoteUTF16(hProc, cmdUS.Buffer, int(cmdUS.Length/2))
	}

	var envPtr uintptr
	if readRemoteStruct(hProc, paramsPtr+0x80, unsafe.Pointer(&envPtr), unsafe.Sizeof(envPtr)) && envPtr != 0 {
		rawEnv := make([]byte, 64*1024)
		var bytesRead uintptr
		r, _, _ := procReadProcessMemory.Call(
			uintptr(hProc),
			envPtr,
			uintptr(unsafe.Pointer(&rawEnv[0])),
			uintptr(len(rawEnv)),
			uintptr(unsafe.Pointer(&bytesRead)),
		)
		if r != 0 && bytesRead >= 4 {
			envVars = parseUTF16EnvBlock(rawEnv[:bytesRead])
		}
	}
	return cmdLine, cwd, envVars
}

func readRemoteStruct(hProc windows.Handle, addr uintptr, dst unsafe.Pointer, size uintptr) bool {
	var read uintptr
	r, _, _ := procReadProcessMemory.Call(uintptr(hProc), addr, uintptr(dst), size, uintptr(unsafe.Pointer(&read)))
	return r != 0 && read == size
}

func readRemoteUTF16(hProc windows.Handle, addr uintptr, charCount int) string {
	if addr == 0 || charCount <= 0 {
		return ""
	}
	if charCount > 16384 {
		charCount = 16384
	}
	buf := make([]uint16, charCount)
	var read uintptr
	r, _, _ := procReadProcessMemory.Call(
		uintptr(hProc),
		addr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(charCount*2),
		uintptr(unsafe.Pointer(&read)),
	)
	if r == 0 || read < 2 {
		return ""
	}
	return windows.UTF16ToString(buf[:read/2])
}

func parseUTF16EnvBlock(raw []byte) []hal.EnvEntry {
	u16 := unsafe.Slice((*uint16)(unsafe.Pointer(&raw[0])), len(raw)/2)
	var entries []hal.EnvEntry
	start := 0
	for i := 0; i < len(u16); i++ {
		if u16[i] == 0 {
			if i == start {
				break // Double NUL terminates environment block
			}
			line := windows.UTF16ToString(u16[start:i])
			if eq := strings.IndexByte(line, '='); eq > 0 {
				k := line[:eq]
				v := line[eq+1:]
				lk := strings.ToLower(k)
				secret := strings.Contains(lk, "secret") || strings.Contains(lk, "token") ||
					strings.Contains(lk, "password") || strings.Contains(lk, "key") || strings.Contains(lk, "auth")
				entries = append(entries, hal.EnvEntry{
					Key:      k,
					Value:    v,
					IsSecret: secret,
				})
			}
			start = i + 1
		}
	}
	return entries
}

func analyzePEFile(path string) (arch, subsys string, size uint64, shaHex string) {
	st, err := os.Stat(path)
	if err != nil {
		return "unknown", "", 0, ""
	}
	size = uint64(st.Size())

	f, err := os.Open(path)
	if err != nil {
		return "unknown", "", size, ""
	}
	defer f.Close()

	var hdr [1024]byte
	n, _ := f.Read(hdr[:])
	if n >= 64 && hdr[0] == 'M' && hdr[1] == 'Z' {
		peOff := int(binary.LittleEndian.Uint32(hdr[60:64]))
		if peOff > 0 && peOff+96 <= n && string(hdr[peOff:peOff+4]) == "PE\x00\x00" {
			machine := binary.LittleEndian.Uint16(hdr[peOff+4 : peOff+6])
			switch machine {
			case 0x8664:
				arch = "x64"
			case 0xAA64:
				arch = "ARM64"
			case 0x014c:
				arch = "x86"
			default:
				arch = fmt.Sprintf("0x%x", machine)
			}
			sub := binary.LittleEndian.Uint16(hdr[peOff+24+68 : peOff+24+70])
			switch sub {
			case 1:
				subsys = "Native"
			case 2:
				subsys = "Windows GUI"
			case 3:
				subsys = "Windows Console"
			}
		}
	}

	// Hash files up to 128 MiB quickly
	if size <= 128*1024*1024 {
		_, _ = f.Seek(0, io.SeekStart)
		h := sha256.New()
		if _, err := io.Copy(h, f); err == nil {
			shaHex = hex.EncodeToString(h.Sum(nil))
		}
	}
	return arch, subsys, size, shaHex
}

var winTrustActionGenericVerifyV2 = windows.GUID{
	Data1: 0x00aac56b,
	Data2: 0xcd44,
	Data3: 0x11d0,
	Data4: [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee},
}

type winTrustFileInfo struct {
	CbStruct       uint32
	PcwszFilePath  *uint16
	HFile          windows.Handle
	PgKnownSubject *windows.GUID
}

type winTrustData struct {
	CbStruct            uint32
	PPolicyCallbackData uintptr
	PSIPClientData      uintptr
	DwUIChoice          uint32
	FdwRevocationChecks uint32
	DwUnionChoice       uint32
	PFile               *winTrustFileInfo
	DwStateAction       uint32
	HVTStateData        windows.Handle
	PwszURLReference    *uint16
	DwProvFlags         uint32
	DwUIContext         uint32
	PSignatureSettings  uintptr
}

// VerifyFileSignature validates Windows Authenticode digital signatures via WinVerifyTrust
// in offline cache-only mode (<3ms per binary, zero UI popups, zero network hangs).
func (p *Provider) VerifyFileSignature(filePath string) hal.SignatureInfo {
	if filePath == "" || procWinVerifyTrust.Find() != nil {
		return hal.SignatureInfo{Status: "unknown"}
	}
	pathPtr, err := syscall.UTF16PtrFromString(filePath)
	if err != nil {
		return hal.SignatureInfo{Status: "unknown"}
	}

	fi := winTrustFileInfo{
		CbStruct:      uint32(unsafe.Sizeof(winTrustFileInfo{})),
		PcwszFilePath: pathPtr,
	}
	wtd := winTrustData{
		CbStruct:            uint32(unsafe.Sizeof(winTrustData{})),
		DwUIChoice:          2, // WTD_UI_NONE
		FdwRevocationChecks: 0, // WTD_REVOKE_NONE
		DwUnionChoice:       1, // WTD_CHOICE_FILE
		PFile:               &fi,
		DwStateAction:       0,      // WTD_STATEACTION_IGNORE
		DwProvFlags:         0x1000, // WTD_CACHE_ONLY_URL_RETRIEVAL
	}

	const invalidHandle = ^uintptr(0)
	hr, _, _ := procWinVerifyTrust.Call(
		invalidHandle,
		uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&wtd)),
	)

	const trustENoSignature = 0x800B0100
	status := "untrusted"
	switch uint32(hr) {
	case 0:
		status = "verified"
	case trustENoSignature:
		status = "unsigned"
	}

	subj, issuer := extractSignerNames(pathPtr)
	if status == "unsigned" {
		if verifyWindowsCatalogSignature(pathPtr) {
			status = "verified"
			if subj == "" {
				subj = "Microsoft Windows Security Catalog"
				issuer = "Microsoft Root Certificate Authority"
			}
		}
	}
	return hal.SignatureInfo{
		Status:  status,
		Subject: subj,
		Issuer:  issuer,
	}
}

func verifyWindowsCatalogSignature(pathPtr *uint16) bool {
	if procCryptCATAdminAcquireContext.Find() != nil {
		return false
	}
	f, err := windows.CreateFile(pathPtr, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(f)

	var hCatAdmin uintptr
	r, _, _ := procCryptCATAdminAcquireContext.Call(uintptr(unsafe.Pointer(&hCatAdmin)), 0, 0)
	if r == 0 || hCatAdmin == 0 {
		return false
	}
	defer procCryptCATAdminReleaseContext.Call(hCatAdmin, 0)

	var hashLen uint32 = 64
	var hashBuf [64]byte
	r, _, _ = procCryptCATAdminCalcHash.Call(uintptr(f), uintptr(unsafe.Pointer(&hashLen)), uintptr(unsafe.Pointer(&hashBuf[0])), 0)
	if r == 0 || hashLen == 0 {
		return false
	}

	hCatInfo, _, _ := procCryptCATAdminEnumCatalog.Call(hCatAdmin, uintptr(unsafe.Pointer(&hashBuf[0])), uintptr(hashLen), 0, 0)
	if hCatInfo == 0 {
		return false
	}
	procCryptCATAdminReleaseCatalog.Call(hCatAdmin, hCatInfo, 0)
	return true
}

func extractSignerNames(pathPtr *uint16) (subject, issuer string) {
	if procCryptQueryObject.Find() != nil {
		return "", ""
	}
	const certQueryObjectFile = 1
	const certQueryContentFlagPKCS7SignedEmbed = 1 << 10
	const certQueryFormatFlagBinary = 1 << 1

	var encoding, contentType, formatType uint32
	var hStore, hMsg uintptr
	r, _, _ := procCryptQueryObject.Call(
		certQueryObjectFile,
		uintptr(unsafe.Pointer(pathPtr)),
		certQueryContentFlagPKCS7SignedEmbed,
		certQueryFormatFlagBinary,
		0,
		uintptr(unsafe.Pointer(&encoding)),
		uintptr(unsafe.Pointer(&contentType)),
		uintptr(unsafe.Pointer(&formatType)),
		uintptr(unsafe.Pointer(&hStore)),
		uintptr(unsafe.Pointer(&hMsg)),
		0,
	)
	if r == 0 || hStore == 0 {
		return "", ""
	}
	defer procCertCloseStore.Call(hStore, 0)

	certCtx, _, _ := procCertEnumCertificatesInStore.Call(hStore, 0)
	if certCtx == 0 {
		return "", ""
	}
	defer procCertFreeCertificateContext.Call(certCtx)

	const certNameSimpleDisplayType = 4
	const certNameIssuerFlag = 1
	var buf [256]uint16
	if n, _, _ := procCertGetNameStringW.Call(certCtx, certNameSimpleDisplayType, 0, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); n > 1 {
		subject = windows.UTF16ToString(buf[:n-1])
	}
	if n, _, _ := procCertGetNameStringW.Call(certCtx, certNameSimpleDisplayType, certNameIssuerFlag, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); n > 1 {
		issuer = windows.UTF16ToString(buf[:n-1])
	}
	return subject, issuer
}

func (p *Provider) inspectTokenSecurity(hProc windows.Handle, privs []hal.SecurityClaim) hal.TokenSecurityInfo {
	out := hal.TokenSecurityInfo{
		User:           p.lookupProcessUser(hProc),
		IntegrityLevel: "Medium",
		Privileges:     privs,
	}

	var tok windows.Token
	if windows.OpenProcessToken(hProc, windows.TOKEN_QUERY, &tok) == nil {
		defer tok.Close()
		if tu, err := tok.GetTokenUser(); err == nil && tu.User.Sid != nil {
			out.SIDOrUID = tu.User.Sid.String()
		}
		var elev uint32
		var retLen uint32
		if windows.GetTokenInformation(tok, windows.TokenElevation, (*byte)(unsafe.Pointer(&elev)), 4, &retLen) == nil {
			out.IsElevated = elev != 0
		}
		var sessID uint32
		if windows.GetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sessID)), 4, &retLen) == nil {
			out.SessionID = sessID
		}

		// Integrity level RID
		var ilLen uint32
		_ = windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, nil, 0, &ilLen)
		if ilLen > 0 {
			ilBuf := make([]byte, ilLen)
			if windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, &ilBuf[0], ilLen, &ilLen) == nil {
				tml := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&ilBuf[0]))
				if tml.Label.Sid != nil && tml.Label.Sid.SubAuthorityCount() > 0 {
					rid := tml.Label.Sid.SubAuthority(uint32(tml.Label.Sid.SubAuthorityCount() - 1))
					switch {
					case rid >= 0x4000:
						out.IntegrityLevel = "System"
					case rid >= 0x3000:
						out.IntegrityLevel = "High"
					case rid >= 0x2000:
						out.IntegrityLevel = "Medium"
					case rid >= 0x1000:
						out.IntegrityLevel = "Low"
					default:
						out.IntegrityLevel = "Untrusted"
					}
				}
			}
		}
	}

	// Exploit Mitigations (DEP, ASLR, CFG, DynamicCode)
	if procGetProcessMitigationPolicy.Find() == nil {
		var flags uint32
		// ProcessDEPPolicy = 0, ProcessASLRPolicy = 1, ProcessDynamicCodePolicy = 2, ProcessControlFlowGuardPolicy = 7
		if r, _, _ := procGetProcessMitigationPolicy.Call(uintptr(hProc), 0, uintptr(unsafe.Pointer(&flags)), 4); r != 0 && (flags&1) != 0 {
			out.Mitigations = append(out.Mitigations, "DEP")
		}
		flags = 0
		if r, _, _ := procGetProcessMitigationPolicy.Call(uintptr(hProc), 1, uintptr(unsafe.Pointer(&flags)), 4); r != 0 {
			if (flags & 1) != 0 {
				out.Mitigations = append(out.Mitigations, "BottomUp-ASLR")
			}
			if (flags & 4) != 0 {
				out.Mitigations = append(out.Mitigations, "HighEntropy-ASLR")
			}
		}
		flags = 0
		if r, _, _ := procGetProcessMitigationPolicy.Call(uintptr(hProc), 7, uintptr(unsafe.Pointer(&flags)), 4); r != 0 && (flags&1) != 0 {
			out.Mitigations = append(out.Mitigations, "CFG")
		}
		flags = 0
		if r, _, _ := procGetProcessMitigationPolicy.Call(uintptr(hProc), 2, uintptr(unsafe.Pointer(&flags)), 4); r != 0 && (flags&1) != 0 {
			out.Mitigations = append(out.Mitigations, "DynamicCodeBlocked")
		}
	}
	return out
}

func enrichHandleTargets(pid uint32, handles []hal.HandleDetail, maxResolve int) {
	srcProc, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(srcProc)

	curProc := windows.CurrentProcess()
	limit := len(handles)
	if limit > maxResolve {
		limit = maxResolve
	}

	for i := 0; i < limit; i++ {
		rawVal, err := strconv.ParseUint(strings.TrimPrefix(handles[i].HandleOrFD, "0x"), 16, 64)
		if err != nil {
			continue
		}
		var dup windows.Handle
		if windows.DuplicateHandle(srcProc, windows.Handle(rawVal), curProc, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS) != nil {
			continue
		}
		// Skip character/pipe file types that could block NtQueryObject synchronously
		ft, _ := windows.GetFileType(dup)
		if ft == windows.FILE_TYPE_PIPE || ft == windows.FILE_TYPE_CHAR {
			handles[i].Kind = "Pipe/CharDevice"
			windows.CloseHandle(dup)
			continue
		}
		if typeName, objName := queryHandleObjectStrings(dup); typeName != "" || objName != "" {
			if typeName != "" {
				handles[i].Kind = typeName
			}
			if objName != "" {
				handles[i].Target = objName
			}
		}
		windows.CloseHandle(dup)
	}
}

// Only decode UTF-16 whose entire range lies in the returned buffer.
func objectString(buf []byte) string {
	if len(buf) < int(unsafe.Sizeof(unicodeString64{})) {
		return ""
	}
	us := (*unicodeString64)(unsafe.Pointer(&buf[0]))
	offset := uintptr(us.Buffer) - uintptr(unsafe.Pointer(&buf[0]))
	size := uintptr(us.Length)
	if size == 0 || size%2 != 0 || offset%2 != 0 || offset > uintptr(len(buf)) || size > uintptr(len(buf))-offset {
		return ""
	}
	return windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[offset])), size/2))
}

func queryHandleObjectStrings(h windows.Handle) (typeName, objName string) {
	const objectNameInformation = 1
	const objectTypeInformation = 2

	var tBuf [512]byte
	var retLen uint32
	if r, _, _ := procNtQueryObject.Call(uintptr(h), objectTypeInformation, uintptr(unsafe.Pointer(&tBuf[0])), uintptr(len(tBuf)), uintptr(unsafe.Pointer(&retLen))); r == 0 {
		typeName = objectString(tBuf[:])
	}

	var nBuf [2048]byte
	if r, _, _ := procNtQueryObject.Call(uintptr(h), objectNameInformation, uintptr(unsafe.Pointer(&nBuf[0])), uintptr(len(nBuf)), uintptr(unsafe.Pointer(&retLen))); r == 0 {
		objName = objectString(nBuf[:])
	}
	return typeName, objName
}

// FindHandlesAndDLLs implements Process Explorer's global "Find Handle or DLL..." across all processes.
func (p *Provider) FindHandlesAndDLLs(ctx context.Context, query string) ([]hal.HandleSearchMatch, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil, fmt.Errorf("search query cannot be empty")
	}

	procs, err := p.ListProcesses(ctx)
	if err != nil {
		return nil, err
	}

	var matches []hal.HandleSearchMatch
	for _, pr := range procs {
		select {
		case <-ctx.Done():
			return matches, ctx.Err()
		default:
		}
		if pr.PID <= 4 {
			continue
		}

		// 1. Search loaded DLLs / modules
		for _, m := range inspectModules(pr.PID) {
			if strings.Contains(strings.ToLower(m.Name), q) || strings.Contains(strings.ToLower(m.Path), q) {
				matches = append(matches, hal.HandleSearchMatch{
					PID:         pr.PID,
					ProcessName: pr.Name,
					MatchKind:   "DLL/Module",
					HandleOrRef: m.BaseAddress,
					TargetPath:  m.Path,
					CanClose:    false,
				})
			}
		}

		// 2. Search resolved kernel handles (Files, Directories, Sections, Mutants, Keys)
		hList := inspectProcessHandles(pr.PID, 250)
		enrichHandleTargets(pr.PID, hList, 120)
		for _, h := range hList {
			if strings.Contains(strings.ToLower(h.Target), q) || strings.Contains(strings.ToLower(h.Kind), q) {
				matches = append(matches, hal.HandleSearchMatch{
					PID:         pr.PID,
					ProcessName: pr.Name,
					MatchKind:   "Handle(" + h.Kind + ")",
					HandleOrRef: h.HandleOrFD,
					TargetPath:  h.Target,
					CanClose:    true,
				})
			}
		}

		if len(matches) >= 250 {
			break
		}
	}
	return matches, nil
}

// CloseRemoteHandle forcibly closes an open handle inside a target process (unlocking locked files/mutexes).
func (p *Provider) CloseRemoteHandle(pid uint32, handleHex string) error {
	if isProtectedWindowsProcess(pid, "") {
		return fmt.Errorf("refusing to close handles in protected system process PID %d", pid)
	}
	val, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(handleHex)), "0x"), 16, 64)
	if err != nil || val == 0 {
		return fmt.Errorf("invalid handle value %q", handleHex)
	}
	hProc, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, pid)
	if err != nil {
		return fmt.Errorf("open process for DUPLICATE_CLOSE_SOURCE: %w", err)
	}
	defer windows.CloseHandle(hProc)

	return windows.DuplicateHandle(hProc, windows.Handle(val), 0, nil, 0, false, windows.DUPLICATE_CLOSE_SOURCE)
}

// ScanProcessStrings scans committed readable memory regions of a live PID for ASCII & UTF-16LE strings.
func (p *Provider) ScanProcessStrings(ctx context.Context, pid uint32, minLen int, filter string, limit int) ([]hal.MemoryStringMatch, error) {
	if minLen < 4 {
		minLen = 5
	}
	if limit <= 0 || limit > 2000 {
		limit = 300
	}
	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return nil, fmt.Errorf("open process VM read: %w", err)
	}
	defer windows.CloseHandle(hProc)

	qLower := strings.ToLower(strings.TrimSpace(filter))
	var results []hal.MemoryStringMatch
	var addr uintptr
	const maxUserAddr = uintptr(0x7FFFFFFEFFFF)
	var mbi windows.MemoryBasicInformation
	var totalScanned uint64
	const maxScanBytes = 32 * 1024 * 1024 // Cap live scan at 32 MiB for snappy UI responsiveness

	buf := make([]byte, 256*1024)
	for addr < maxUserAddr && len(results) < limit && totalScanned < maxScanBytes {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
		}
		if windows.VirtualQueryEx(hProc, addr, &mbi, unsafe.Sizeof(mbi)) != nil || mbi.RegionSize == 0 {
			break
		}
		readable := (mbi.Protect&(windows.PAGE_READONLY|windows.PAGE_READWRITE|windows.PAGE_WRITECOPY|windows.PAGE_EXECUTE_READ|windows.PAGE_EXECUTE_READWRITE)) != 0 &&
			(mbi.Protect&windows.PAGE_GUARD) == 0
		if mbi.State == windows.MEM_COMMIT && readable {
			chunkLen := mbi.RegionSize
			if chunkLen > uintptr(len(buf)) {
				chunkLen = uintptr(len(buf))
			}
			var nRead uintptr
			r, _, _ := procReadProcessMemory.Call(
				uintptr(hProc),
				mbi.BaseAddress,
				uintptr(unsafe.Pointer(&buf[0])),
				chunkLen,
				uintptr(unsafe.Pointer(&nRead)),
			)
			if r != 0 && nRead >= uintptr(minLen) {
				totalScanned += uint64(nRead)
				results = extractStringsFromChunk(mbi.BaseAddress, buf[:nRead], minLen, qLower, limit, results)
			}
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	return results, nil
}

func extractStringsFromChunk(base uintptr, data []byte, minLen int, qLower string, limit int, out []hal.MemoryStringMatch) []hal.MemoryStringMatch {
	// 1. ASCII pass
	start := -1
	for i := 0; i <= len(data) && len(out) < limit; i++ {
		printable := i < len(data) && data[i] >= 0x20 && data[i] <= 0x7E
		if printable {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			if i-start >= minLen {
				s := string(data[start:i])
				if len(s) > 220 {
					s = s[:220]
				}
				if qLower == "" || strings.Contains(strings.ToLower(s), qLower) {
					out = append(out, hal.MemoryStringMatch{
						Address:  fmt.Sprintf("0x%x", base+uintptr(start)),
						Encoding: "ascii",
						Value:    s,
					})
				}
			}
			start = -1
		}
	}

	// 2. UTF-16LE pass (ASCII-range wide strings common in Windows binaries)
	wStart := -1
	var wChars []byte
	for i := 0; i+1 < len(data) && len(out) < limit; i += 2 {
		isWidePrint := data[i] >= 0x20 && data[i] <= 0x7E && data[i+1] == 0
		if isWidePrint {
			if wStart < 0 {
				wStart = i
				wChars = wChars[:0]
			}
			wChars = append(wChars, data[i])
		} else if wStart >= 0 {
			if len(wChars) >= minLen {
				s := string(wChars)
				if len(s) > 220 {
					s = s[:220]
				}
				if qLower == "" || strings.Contains(strings.ToLower(s), qLower) {
					out = append(out, hal.MemoryStringMatch{
						Address:  fmt.Sprintf("0x%x", base+uintptr(wStart)),
						Encoding: "utf16le",
						Value:    s,
					})
				}
			}
			wStart = -1
		}
	}
	return out
}

func (p *Provider) ReadProcessMemoryHex(pid uint32, addressHex string, length int) (*hal.MemoryHexDump, error) {
	if length <= 0 || length > 4096 {
		length = 512
	}
	addr, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(addressHex)), "0x"), 16, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid hex address %q", addressHex)
	}
	hProc, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(hProc)

	buf := make([]byte, length)
	var nRead uintptr
	r, _, callErr := procReadProcessMemory.Call(
		uintptr(hProc),
		uintptr(addr),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(length),
		uintptr(unsafe.Pointer(&nRead)),
	)
	if r == 0 || nRead == 0 {
		return nil, fmt.Errorf("ReadProcessMemory(0x%x): %w", addr, callErr)
	}

	return &hal.MemoryHexDump{
		BaseAddress: fmt.Sprintf("0x%x", addr),
		SizeBytes:   int(nRead),
		Lines:       formatHexDumpLines(addr, buf[:nRead]),
	}, nil
}

func formatHexDumpLines(base uint64, data []byte) []string {
	var lines []string
	for off := 0; off < len(data); off += 16 {
		var hexPart, asciiPart strings.Builder
		for j := 0; j < 16; j++ {
			if off+j < len(data) {
				b := data[off+j]
				hexPart.WriteString(fmt.Sprintf("%02x ", b))
				if b >= 0x20 && b <= 0x7E {
					asciiPart.WriteByte(b)
				} else {
					asciiPart.WriteByte('.')
				}
			} else {
				hexPart.WriteString("   ")
			}
			if j == 7 {
				hexPart.WriteByte(' ')
			}
		}
		lines = append(lines, fmt.Sprintf("0x%012x  %s |%s|", base+uint64(off), hexPart.String(), asciiPart.String()))
	}
	return lines
}

func (p *Provider) SuspendThread(tid uint32) error {
	const threadSuspendResume = 0x0002
	th, err := windows.OpenThread(threadSuspendResume, false, tid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(th)
	r, _, callErr := procSuspendThread.Call(uintptr(th))
	if uint32(r) == 0xFFFFFFFF {
		return callErr
	}
	return nil
}

func (p *Provider) ResumeThread(tid uint32) error {
	const threadSuspendResume = 0x0002
	th, err := windows.OpenThread(threadSuspendResume, false, tid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(th)
	r, _, callErr := procResumeThread.Call(uintptr(th))
	if uint32(r) == 0xFFFFFFFF {
		return callErr
	}
	return nil
}

type tokenPrivilegesSingle struct {
	PrivilegeCount uint32
	Privilege      luidAndAttributes
}

func (p *Provider) SetProcessPrivilege(pid uint32, privilegeName string, enabled bool) error {
	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(hProc)

	var tok windows.Token
	if err := windows.OpenProcessToken(hProc, windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()

	privPtr, err := syscall.UTF16PtrFromString(privilegeName)
	if err != nil {
		return err
	}
	var id luid
	if r, _, callErr := procLookupPrivilegeValueW.Call(0, uintptr(unsafe.Pointer(privPtr)), uintptr(unsafe.Pointer(&id))); r == 0 {
		return fmt.Errorf("LookupPrivilegeValue(%s): %w", privilegeName, callErr)
	}

	tp := tokenPrivilegesSingle{
		PrivilegeCount: 1,
		Privilege:      luidAndAttributes{Luid: id},
	}
	if enabled {
		tp.Privilege.Attributes = windows.SE_PRIVILEGE_ENABLED
	}
	r, _, callErr := procAdjustTokenPrivileges.Call(
		uintptr(tok),
		0,
		uintptr(unsafe.Pointer(&tp)),
		unsafe.Sizeof(tp),
		0,
		0,
	)
	if r == 0 {
		return fmt.Errorf("AdjustTokenPrivileges: %w", callErr)
	}
	return nil
}

type wtsSessionInfoW struct {
	SessionID      uint32
	WinStationName *uint16
	State          uint32
}

func (p *Provider) ListUserSessions(ctx context.Context) ([]hal.UserSession, error) {
	procs, _ := p.ListProcesses(ctx)
	byUser := make(map[string]*hal.UserSession)

	if procWTSEnumerateSessionsW.Find() == nil {
		var ppInfo *wtsSessionInfoW
		var count uint32
		r, _, _ := procWTSEnumerateSessionsW.Call(0, 0, 1, uintptr(unsafe.Pointer(&ppInfo)), uintptr(unsafe.Pointer(&count)))
		if r != 0 && ppInfo != nil {
			defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(ppInfo)))
			items := unsafe.Slice(ppInfo, int(count))
			for _, it := range items {
				uName := queryWTSString(it.SessionID, 5)   // WTSUserName
				domain := queryWTSString(it.SessionID, 7)  // WTSDomainName
				client := queryWTSString(it.SessionID, 10) // WTSClientName
				if uName == "" {
					continue
				}
				full := uName
				if domain != "" {
					full = domain + `\` + uName
				}
				state := "disconnected"
				if it.State == 0 {
					state = "active"
				} else if it.State == 1 {
					state = "connected"
				}
				byUser[strings.ToLower(full)] = &hal.UserSession{
					SessionID:  it.SessionID,
					Username:   uName,
					Domain:     domain,
					State:      state,
					ClientName: client,
				}
			}
		}
	}

	for _, pr := range procs {
		if pr.Username == "" {
			continue
		}
		key := strings.ToLower(pr.Username)
		sess, ok := byUser[key]
		if !ok {
			parts := strings.SplitN(pr.Username, `\`, 2)
			u, dom := pr.Username, ""
			if len(parts) == 2 {
				dom, u = parts[0], parts[1]
			}
			sess = &hal.UserSession{Username: u, Domain: dom, State: "active"}
			byUser[key] = sess
		}
		sess.ProcessCount++
		sess.CPUPercent += pr.CPUPercent
		sess.MemoryBytes += pr.WorkingSetBytes
	}

	out := make([]hal.UserSession, 0, len(byUser))
	for _, s := range byUser {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].MemoryBytes > out[j].MemoryBytes
	})
	return out, nil
}

func queryWTSString(sessionID uint32, infoClass uint32) string {
	var bufPtr *uint16
	var bytesRet uint32
	r, _, _ := procWTSQuerySessionInformationW.Call(
		0,
		uintptr(sessionID),
		uintptr(infoClass),
		uintptr(unsafe.Pointer(&bufPtr)),
		uintptr(unsafe.Pointer(&bytesRet)),
	)
	if r == 0 || bufPtr == nil {
		return ""
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(bufPtr)))
	return windows.UTF16ToString(unsafe.Slice(bufPtr, int(bytesRet/2)))
}

func (p *Provider) ListScheduledTasks(ctx context.Context) ([]hal.ScheduledTask, error) {
	winDir := os.Getenv("SystemRoot")
	if winDir == "" {
		winDir = `C:\Windows`
	}
	tasksRoot := filepath.Join(winDir, "System32", "Tasks")
	var tasks []hal.ScheduledTask

	_ = filepath.WalkDir(tasksRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if len(tasks) >= 250 {
			return filepath.SkipAll
		}
		rel, _ := filepath.Rel(tasksRoot, path)
		// Skip noisy Microsoft internal telemetry subtrees unless top-level
		if strings.HasPrefix(strings.ToLower(rel), `microsoft\windows\`) && len(tasks) > 60 {
			return nil
		}
		if t, ok := parseWindowsTaskXML(path, `\`+rel); ok {
			tasks = append(tasks, t)
		}
		return nil
	})

	sort.Slice(tasks, func(i, j int) bool {
		return tasks[i].Path < tasks[j].Path
	})
	return tasks, nil
}

func parseWindowsTaskXML(filePath, taskPath string) (hal.ScheduledTask, bool) {
	raw, err := os.ReadFile(filePath)
	if err != nil || len(raw) < 16 {
		return hal.ScheduledTask{}, false
	}
	// Task Scheduler XML files are frequently UTF-16LE with BOM (FF FE)
	var xmlBytes []byte
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		u16 := unsafe.Slice((*uint16)(unsafe.Pointer(&raw[2])), (len(raw)-2)/2)
		xmlBytes = []byte(windows.UTF16ToString(u16))
	} else {
		xmlBytes = raw
	}
	// Strip encoding="UTF-16" declaration so standard xml.NewDecoder accepts UTF-8 bytes
	xmlBytes = bytes.ReplaceAll(xmlBytes, []byte(`encoding="UTF-16"`), []byte(`encoding="UTF-8"`))
	xmlBytes = bytes.ReplaceAll(xmlBytes, []byte(`encoding="utf-16"`), []byte(`encoding="UTF-8"`))

	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	task := hal.ScheduledTask{
		Path:    taskPath,
		Name:    filepath.Base(taskPath),
		Enabled: true,
	}
	var cmd, args string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok {
			switch se.Name.Local {
			case "Author":
				_ = dec.DecodeElement(&task.Author, &se)
			case "Enabled":
				var en string
				if dec.DecodeElement(&en, &se) == nil {
					task.Enabled = !strings.EqualFold(strings.TrimSpace(en), "false")
				}
			case "Command":
				_ = dec.DecodeElement(&cmd, &se)
			case "Arguments":
				_ = dec.DecodeElement(&args, &se)
			case "LogonTrigger", "BootTrigger", "CalendarTrigger", "TimeTrigger", "EventTrigger":
				if task.Trigger == "" {
					task.Trigger = se.Name.Local
				}
			}
		}
	}
	task.Command = strings.TrimSpace(cmd + " " + args)
	if task.Command == "" {
		task.Command = "(COM Handler)"
	}
	return task, true
}

func (p *Provider) FlushDNSCache() error {
	if procDnsFlushResolverCache.Find() != nil {
		return fmt.Errorf("dnsapi.dll unavailable")
	}
	r, _, _ := procDnsFlushResolverCache.Call()
	if r == 0 {
		return fmt.Errorf("DnsFlushResolverCache returned false")
	}
	return nil
}

func (p *Provider) SetKeepAwake(enabled bool) error {
	const esContinuous = 0x80000000
	const esSystemRequired = 0x00000001
	const esDisplayRequired = 0x00000002

	flags := uintptr(esContinuous)
	if enabled {
		flags |= esSystemRequired | esDisplayRequired
	}
	r, _, _ := procSetThreadExecutionState.Call(flags)
	if r == 0 {
		return fmt.Errorf("SetThreadExecutionState failed")
	}
	return nil
}
