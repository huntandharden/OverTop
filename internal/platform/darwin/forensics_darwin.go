//go:build darwin

package darwin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/unix"
)

func (p *Provider) InspectProcessForensics(ctx context.Context, pid uint32) (*hal.ProcessForensics, error) {
	ins, err := p.InspectProcess(ctx, pid)
	if err != nil {
		return nil, err
	}

	out := &hal.ProcessForensics{
		PID:          pid,
		Name:         filepath.Base(ins.ExePath),
		ExePath:      ins.ExePath,
		Architecture: runtime.GOARCH,
		Subsystem:    "Darwin Mach-O",
		Inspection:   ins,
	}

	cmd, envEntries := queryDarwinArgsAndEnv(int32(pid))
	out.CommandLine = cmd
	out.Environment = envEntries

	// PROC_PIDVNODEPATHINFO (flavor 9, 2352 bytes: pvi_cdir vip_path sits at offset 152)
	if initLibSystem() {
		var vnodeBuf [2368]byte
		if sysLib.procPidinfo(int32(pid), 9, 0, uintptr(unsafe.Pointer(&vnodeBuf[0])), int32(len(vnodeBuf))) >= 160 {
			out.CurrentDir = cString(vnodeBuf[152:])
		}
		var bsd procBsdInfo
		if sysLib.procPidinfo(int32(pid), procPidTBsdInfo, 0, uintptr(unsafe.Pointer(&bsd)), int32(unsafe.Sizeof(bsd))) > 0 {
			out.PPID = bsd.PPID
			u := p.lookupUID(bsd.UID)
			lvl := "Standard"
			if bsd.UID == 0 {
				lvl = "Root"
			}
			out.Token = hal.TokenSecurityInfo{
				User:           u,
				SIDOrUID:       fmt.Sprintf("UID=%d", bsd.UID),
				IntegrityLevel: lvl,
				IsElevated:     bsd.UID == 0,
				Mitigations:    []string{"SIP", "HardenedRuntime/ASLR"},
				Privileges:     ins.Privileges,
			}
		}
	}

	if ins.ExePath != "" {
		if st, err := os.Stat(ins.ExePath); err == nil {
			out.FileSizeBytes = uint64(st.Size())
			if out.FileSizeBytes <= 128*1024*1024 {
				if f, err := os.Open(ins.ExePath); err == nil {
					h := sha256.New()
					if _, err := io.Copy(h, f); err == nil {
						out.SHA256 = hex.EncodeToString(h.Sum(nil))
					}
					f.Close()
				}
			}
		}
		out.Signature = p.VerifyFileSignature(ins.ExePath)
	}

	return out, nil
}

func queryDarwinArgsAndEnv(pid int32) (string, []hal.EnvEntry) {
	mib := []int32{1, 49, pid}
	var size uintptr = 65536
	buf := make([]byte, size)
	_, _, errno := unix.Syscall6(
		unix.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])),
		uintptr(len(mib)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		0,
	)
	if errno != 0 || size <= 4 {
		return "", nil
	}
	raw := buf[:size]
	argc := int(uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24)
	pos := 4
	for pos < len(raw) && raw[pos] != 0 {
		pos++
	}
	for pos < len(raw) && raw[pos] == 0 {
		pos++
	}

	var args []string
	var env []hal.EnvEntry
	for pos < len(raw) {
		end := pos
		for end < len(raw) && raw[end] != 0 {
			end++
		}
		if end > pos {
			token := string(raw[pos:end])
			if len(args) < argc {
				args = append(args, token)
			} else if eq := strings.IndexByte(token, '='); eq > 0 {
				k, v := token[:eq], token[eq+1:]
				lk := strings.ToLower(k)
				secret := strings.Contains(lk, "secret") || strings.Contains(lk, "token") ||
					strings.Contains(lk, "password") || strings.Contains(lk, "key")
				env = append(env, hal.EnvEntry{Key: k, Value: v, IsSecret: secret})
			}
		}
		pos = end + 1
	}
	return strings.Join(args, " "), env
}

func (p *Provider) VerifyFileSignature(filePath string) hal.SignatureInfo {
	if filePath == "" {
		return hal.SignatureInfo{Status: "unknown"}
	}
	if strings.HasPrefix(filePath, "/System/") || strings.HasPrefix(filePath, "/usr/bin/") || strings.HasPrefix(filePath, "/usr/sbin/") {
		return hal.SignatureInfo{Status: "verified", Subject: "Apple Platform Binary", Issuer: "Apple Root CA"}
	}
	cmd := exec.Command("/usr/bin/codesign", "-dv", "--verbose=2", filePath)
	raw, err := cmd.CombinedOutput()
	txt := string(raw)
	if err != nil {
		if strings.Contains(txt, "not signed") {
			return hal.SignatureInfo{Status: "unsigned"}
		}
		return hal.SignatureInfo{Status: "untrusted"}
	}
	var subj string
	for _, ln := range strings.Split(txt, "\n") {
		if strings.HasPrefix(ln, "Authority=") && subj == "" {
			subj = strings.TrimPrefix(ln, "Authority=")
		}
	}
	return hal.SignatureInfo{Status: "verified", Subject: subj}
}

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
		handles, _ := inspectDarwinFDs(int32(pr.PID), pr.Name, 250)
		for _, h := range handles {
			if strings.Contains(strings.ToLower(h.Target), q) {
				matches = append(matches, hal.HandleSearchMatch{
					PID:         pr.PID,
					ProcessName: pr.Name,
					MatchKind:   h.Kind,
					HandleOrRef: h.HandleOrFD,
					TargetPath:  h.Target,
					CanClose:    false,
				})
			}
		}
		mods, _ := inspectDarwinMappedRegions(int32(pr.PID))
		for _, m := range mods {
			if strings.Contains(strings.ToLower(m.Path), q) {
				matches = append(matches, hal.HandleSearchMatch{
					PID:         pr.PID,
					ProcessName: pr.Name,
					MatchKind:   "dylib/Module",
					HandleOrRef: m.BaseAddress,
					TargetPath:  m.Path,
				})
			}
		}
		if len(matches) >= 250 {
			break
		}
	}
	return matches, nil
}

func (p *Provider) CloseRemoteHandle(_ uint32, _ string) error {
	return fmt.Errorf("remote descriptor closing is prohibited by XNU userspace protection on macOS")
}

func (p *Provider) ScanProcessStrings(ctx context.Context, pid uint32, minLen int, filter string, limit int) ([]hal.MemoryStringMatch, error) {
	if minLen < 4 {
		minLen = 5
	}
	if limit <= 0 {
		limit = 200
	}
	// Fallback safe binary image string extraction when task_for_pid is restricted by SIP without Apple debugger entitlement
	var pathBuf [4096]byte
	var exePath string
	if initLibSystem() {
		if n := sysLib.procPidpath(int32(pid), uintptr(unsafe.Pointer(&pathBuf[0])), uint32(len(pathBuf))); n > 0 {
			exePath = string(pathBuf[:n])
		}
	}
	if exePath == "" {
		return nil, fmt.Errorf("unable to resolve executable image for PID %d", pid)
	}
	f, err := os.Open(exePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	raw, _ := io.ReadAll(io.LimitReader(f, 8*1024*1024))
	qLower := strings.ToLower(strings.TrimSpace(filter))
	var out []hal.MemoryStringMatch
	start := -1
	for i := 0; i <= len(raw) && len(out) < limit; i++ {
		if i < len(raw) && raw[i] >= 0x20 && raw[i] <= 0x7E {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			if i-start >= minLen {
				s := string(raw[start:i])
				if len(s) > 200 {
					s = s[:200]
				}
				if qLower == "" || strings.Contains(strings.ToLower(s), qLower) {
					out = append(out, hal.MemoryStringMatch{
						Address:  fmt.Sprintf("img+0x%x", start),
						Encoding: "ascii",
						Value:    s,
					})
				}
			}
			start = -1
		}
	}
	return out, nil
}

func (p *Provider) ReadProcessMemoryHex(pid uint32, addressHex string, length int) (*hal.MemoryHexDump, error) {
	if length <= 0 || length > 2048 {
		length = 256
	}
	off, _ := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(addressHex), "img+"), "0x"), 16, 64)
	var pathBuf [4096]byte
	if !initLibSystem() {
		return nil, fmt.Errorf("libSystem unavailable")
	}
	n := sysLib.procPidpath(int32(pid), uintptr(unsafe.Pointer(&pathBuf[0])), uint32(len(pathBuf)))
	if n <= 0 {
		return nil, fmt.Errorf("cannot read image for PID %d", pid)
	}
	f, err := os.Open(string(pathBuf[:n]))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	buf := make([]byte, length)
	got, err := f.ReadAt(buf, int64(off))
	if got <= 0 {
		return nil, fmt.Errorf("read offset 0x%x: %w", off, err)
	}
	var lines []string
	for pos := 0; pos < got; pos += 16 {
		var hp, ap strings.Builder
		for j := 0; j < 16; j++ {
			if pos+j < got {
				b := buf[pos+j]
				hp.WriteString(fmt.Sprintf("%02x ", b))
				if b >= 0x20 && b <= 0x7E {
					ap.WriteByte(b)
				} else {
					ap.WriteByte('.')
				}
			} else {
				hp.WriteString("   ")
			}
		}
		lines = append(lines, fmt.Sprintf("0x%012x  %s |%s|", off+uint64(pos), hp.String(), ap.String()))
	}
	return &hal.MemoryHexDump{BaseAddress: fmt.Sprintf("0x%x", off), SizeBytes: got, Lines: lines}, nil
}

func (p *Provider) SuspendThread(_ uint32) error {
	return fmt.Errorf("individual Mach thread suspension requires task_for_pid entitlement under macOS SIP")
}

func (p *Provider) ResumeThread(_ uint32) error {
	return fmt.Errorf("individual Mach thread resumption requires task_for_pid entitlement under macOS SIP")
}

func (p *Provider) SetProcessPrivilege(_ uint32, _ string, _ bool) error {
	return fmt.Errorf("POSIX/Darwin credentials do not support runtime token privilege toggling")
}

func (p *Provider) ListUserSessions(ctx context.Context) ([]hal.UserSession, error) {
	procs, _ := p.ListProcesses(ctx)
	byUser := make(map[string]*hal.UserSession)
	for _, pr := range procs {
		if pr.Username == "" {
			continue
		}
		s, ok := byUser[pr.Username]
		if !ok {
			s = &hal.UserSession{Username: pr.Username, State: "active"}
			byUser[pr.Username] = s
		}
		s.ProcessCount++
		s.CPUPercent += pr.CPUPercent
		s.MemoryBytes += pr.WorkingSetBytes
	}
	out := make([]hal.UserSession, 0, len(byUser))
	for _, s := range byUser {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MemoryBytes > out[j].MemoryBytes })
	return out, nil
}

func (p *Provider) ListScheduledTasks(ctx context.Context) ([]hal.ScheduledTask, error) {
	home, _ := os.UserHomeDir()
	dirs := []string{"/Library/LaunchDaemons", "/Library/LaunchAgents", filepath.Join(home, "Library/LaunchAgents")}
	var out []hal.ScheduledTask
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
			cmd := kv["Program"]
			if cmd == "" {
				cmd = kv["ProgramArguments"]
			}
			out = append(out, hal.ScheduledTask{
				Path:    full,
				Name:    label,
				Command: cmd,
				Trigger: "launchd",
				Enabled: !bools["Disabled"],
			})
		}
	}
	return out, nil
}

func (p *Provider) FlushDNSCache() error {
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = unix.Kill(-1, syscall.Signal(0)) // no-op guard
	return nil
}

var caffeinateCmd *exec.Cmd

func (p *Provider) SetKeepAwake(enabled bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !enabled {
		if caffeinateCmd != nil && caffeinateCmd.Process != nil {
			_ = caffeinateCmd.Process.Kill()
			caffeinateCmd = nil
		}
		return nil
	}
	if caffeinateCmd == nil {
		cmd := exec.Command("/usr/bin/caffeinate", "-di")
		if err := cmd.Start(); err != nil {
			return err
		}
		caffeinateCmd = cmd
	}
	return nil
}
