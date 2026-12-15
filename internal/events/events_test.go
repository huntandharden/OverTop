package events

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"
)

func u16z(s string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(s + "\x00")) {
		b = append(b, byte(c), byte(c>>8))
	}
	return b
}

func TestParseKernelProcess(t *testing.T) {
	const ft = 133_500_000_000_000_000 // some FILETIME
	start := make([]byte, 24)
	binary.LittleEndian.PutUint32(start[0:], 4321)
	binary.LittleEndian.PutUint64(start[4:], ft)
	binary.LittleEndian.PutUint32(start[12:], 1234)
	start = append(start, u16z("cmd.exe")...)
	ev, ok := parseKernelProcess(etwProcessStartID, start)
	if !ok || ev.Kind != ProcessStart || ev.PID != 4321 || ev.PPID != 1234 || ev.Image != "cmd.exe" || ev.Time.IsZero() {
		t.Fatalf("start: %+v ok=%v", ev, ok)
	}
	stop := make([]byte, 28)
	binary.LittleEndian.PutUint32(stop[0:], 4321)
	binary.LittleEndian.PutUint64(stop[12:], ft)
	binary.LittleEndian.PutUint32(stop[20:], 7)
	ev, ok = parseKernelProcess(etwProcessStopID, stop)
	if !ok || ev.Kind != ProcessExit || ev.PID != 4321 || ev.ExitCode != 7 {
		t.Fatalf("stop: %+v ok=%v", ev, ok)
	}
	for _, short := range [][]byte{nil, make([]byte, 10), make([]byte, 23)} {
		if _, ok := parseKernelProcess(etwProcessStartID, short); ok {
			t.Fatal("short buffer accepted")
		}
	}
	if _, ok := parseKernelProcess(99, start); ok {
		t.Fatal("unknown id accepted")
	}
}

func procMsg(what, pid, tgid, code uint32) []byte {
	b := make([]byte, procEventData+16)
	binary.LittleEndian.PutUint32(b[0:], uint32(len(b)))
	binary.LittleEndian.PutUint32(b[nlmsgHdrLen:], cnIdxProc)
	binary.LittleEndian.PutUint32(b[nlmsgHdrLen+4:], cnValProc)
	binary.LittleEndian.PutUint32(b[nlmsgHdrLen+cnMsgLen:], what)
	binary.LittleEndian.PutUint32(b[procEventData:], pid)
	binary.LittleEndian.PutUint32(b[procEventData+4:], tgid)
	binary.LittleEndian.PutUint32(b[procEventData+8:], code)
	return b
}

func TestParseProcConn(t *testing.T) {
	buf := append(procMsg(procEventExec, 50, 50, 0), procMsg(procEventExit, 51, 51, 9)...)
	evs := parseProcConn(buf)
	if len(evs) != 2 || evs[0].what != procEventExec || evs[0].tgid != 50 || evs[1].what != procEventExit || evs[1].exitCode != 9 {
		t.Fatalf("%+v", evs)
	}
	if got := parseProcConn(procMsg(0x1, 1, 2, 3)); len(got) != 0 { // fork: ignored
		t.Fatalf("fork not ignored: %+v", got)
	}
	// Garbage and truncation must not panic.
	good := procMsg(procEventExec, 1, 1, 0)
	for n := 0; n < len(good); n++ {
		parseProcConn(good[:n])
	}
	bad := append([]byte(nil), good...)
	binary.LittleEndian.PutUint32(bad[0:], 0xffffffff)
	parseProcConn(bad)
	if len(buildListenRequest(1)) != 40 {
		t.Fatal("listen request size")
	}
}

func FuzzParseProcConn(f *testing.F) {
	f.Add(procMsg(procEventExec, 1, 1, 0))
	f.Fuzz(func(t *testing.T, b []byte) { parseProcConn(b) })
}

func FuzzParseKernelProcess(f *testing.F) {
	f.Add(uint16(1), make([]byte, 40))
	f.Fuzz(func(t *testing.T, id uint16, b []byte) { parseKernelProcess(id, b) })
}

func TestProviderEventsSynthetic(t *testing.T) {
	now := time.Unix(0, 0)
	// File create: 32 bytes of fixed fields (pointers, ids) followed by the path.
	file := append(make([]byte, 32), u16z(`\Device\HarddiskVolume3\Users\a\x.txt`)...)
	ev, ok := ParseProviderEvent(ProvFile, 12, file, 100, 7, now)
	if !ok || ev.Kind != FileOp || ev.Op != "Create" || ev.PID != 100 || ev.TID != 7 || ev.Path != `\Device\HarddiskVolume3\Users\a\x.txt` {
		t.Fatalf("file: %+v ok=%v", ev, ok)
	}
	// Registry set-value: key name then value name.
	reg := append(make([]byte, 24), u16z(`\REGISTRY\MACHINE\SOFTWARE\Run`)...)
	reg = append(reg, u16z("Updater")...)
	ev, ok = ParseProviderEvent(ProvRegistry, 5, reg, 5, 6, now)
	if !ok || ev.Kind != RegistryOp || ev.Op != "SetValue" || ev.Path != `\REGISTRY\MACHINE\SOFTWARE\Run\Updater` {
		t.Fatalf("registry: %+v", ev)
	}
	// TCPv4 connect: pid, size, daddr, saddr, dport/sport in network order.
	n := make([]byte, 24)
	binary.LittleEndian.PutUint32(n[0:], 4242)
	copy(n[8:], []byte{93, 184, 216, 34})
	copy(n[12:], []byte{10, 0, 0, 5})
	binary.BigEndian.PutUint16(n[16:], 443)
	binary.BigEndian.PutUint16(n[18:], 51000)
	ev, ok = ParseProviderEvent(ProvNetwork, 12, n, 1, 1, now)
	if !ok || ev.Kind != NetConnect || ev.PID != 4242 || ev.Remote != "93.184.216.34:443" || ev.Local != "10.0.0.5:51000" {
		t.Fatalf("network: %+v", ev)
	}
	// DNS query: name is the first string.
	ev, ok = ParseProviderEvent(ProvDNS, 3006, append(u16z("example.com"), make([]byte, 16)...), 9, 9, now)
	if !ok || ev.Kind != DNSQuery || ev.Path != "example.com" || ev.Op != "Query" {
		t.Fatalf("dns: %+v", ev)
	}
	// Image load.
	ev, ok = ParseImageLoad(append(make([]byte, 48), u16z(`\Windows\System32\evil.dll`)...), 3, 4, now)
	if !ok || ev.Kind != ImageLoad || ev.Path != `\Windows\System32\evil.dll` {
		t.Fatalf("image: %+v", ev)
	}
	// Unknown ids and empty/short payloads are ignored, never panic.
	for _, c := range []struct {
		k  ProviderKind
		id uint16
		b  []byte
	}{{ProvFile, 99, file}, {ProvFile, 12, nil}, {ProvNetwork, 12, make([]byte, 5)}, {ProvDNS, 1, u16z("x.com")}, {ProvRegistry, 5, make([]byte, 8)}, {ProviderKind(99), 1, file}} {
		if _, ok := ParseProviderEvent(c.k, c.id, c.b, 1, 1, now); ok {
			t.Fatalf("accepted %+v", c)
		}
	}
}

func TestParseProviderList(t *testing.T) {
	specs, img, err := ParseProviderList("")
	if err != nil || img || len(specs) != 2 {
		t.Fatalf("defaults: %v %v %v", specs, img, err)
	}
	specs, img, err = ParseProviderList("file, Registry,image")
	if err != nil || !img || len(specs) != 2 {
		t.Fatalf("custom: %v %v %v", specs, img, err)
	}
	if _, _, err := ParseProviderList("bogus"); err == nil {
		t.Fatal("unknown provider accepted")
	}
	if specs, _, _ := ParseProviderList("none"); len(specs) != 0 {
		t.Fatal("none must disable optional providers")
	}
}

func FuzzParseProviderEvent(f *testing.F) {
	f.Add(uint8(1), uint16(12), make([]byte, 40))
	f.Fuzz(func(t *testing.T, k uint8, id uint16, b []byte) {
		ParseProviderEvent(ProviderKind(k%6), id, b, 1, 1, time.Unix(0, 0))
		ParseImageLoad(b, 1, 1, time.Unix(0, 0))
	})
}
