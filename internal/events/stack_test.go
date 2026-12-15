package events

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestParseStackExtAndModuleResolve(t *testing.T) {
	raw := make([]byte, 8+4*8)
	binary.LittleEndian.PutUint64(raw, 0xDEAD) // MatchId, ignored
	binary.LittleEndian.PutUint64(raw[8:], 0x7ff800001010)
	binary.LittleEndian.PutUint64(raw[16:], 0x7ff700002020)
	binary.LittleEndian.PutUint64(raw[24:], 0x1) // unmapped
	binary.LittleEndian.PutUint64(raw[32:], 0)   // terminator
	fr := ParseStackExt(raw)
	if len(fr) != 3 || fr[0] != 0x7ff800001010 {
		t.Fatalf("frames %x", fr)
	}
	mm := NewModuleMap()
	mm.Add(42, 0x7ff800000000, 0x100000, `C:\Windows\System32\ntdll.dll`)
	mm.Add(42, 0x7ff700000000, 0x10000, `C:\x\app.exe`)
	mm.Add(42, 0, 10, "ignored")          // zero base ignored
	mm.Add(42, 0x1000, 1<<40, "huge.dll") // absurd size ignored
	got := mm.FormatStack(42, fr, nil)
	if got[0] != "ntdll.dll+0x1010" || got[1] != "app.exe+0x2020" || got[2] != "0x1" {
		t.Fatalf("%v", got)
	}
	// A symbolizer result wins over module+offset; empty falls back.
	g2 := mm.FormatStack(42, fr[:2], func(pid uint32, a uint64) string {
		if a == fr[0] {
			return "ntdll!NtCreateFile+0x14"
		}
		return ""
	})
	if g2[0] != "ntdll!NtCreateFile+0x14" || g2[1] != "app.exe+0x2020" {
		t.Fatalf("%v", g2)
	}
	mm.Remove(42)
	if mm.Format(42, fr[0]) != "0x7ff800001010" {
		t.Fatal("Remove must forget the process")
	}
	if ParseStackExt([]byte{1, 2, 3}) != nil || len(ParseStackExt(make([]byte, 8+8*100))) != 0 {
		t.Fatal("short / zero payloads must yield no frames")
	}
}

func TestParseImageLoadBase(t *testing.T) {
	data := make([]byte, 16)
	binary.LittleEndian.PutUint64(data, 0x7ff800000000)
	binary.LittleEndian.PutUint64(data[8:], 0x1f0000)
	data = append(data, utf16le(`\Device\HarddiskVolume3\Windows\System32\ntdll.dll`)...)
	ev, ok := ParseImageLoad(data, 4, 5, time.Now())
	if !ok || ev.ImageBase != 0x7ff800000000 || ev.ImageSize != 0x1f0000 {
		t.Fatalf("%+v ok=%v", ev, ok)
	}
}

func FuzzParseStackExt(f *testing.F) {
	f.Add(make([]byte, 40))
	f.Fuzz(func(t *testing.T, b []byte) { ParseStackExt(b) })
}

func utf16le(s string) []byte {
	var b []byte
	for _, r := range s {
		b = append(b, byte(r), byte(r>>8))
	}
	return append(b, 0, 0)
}
