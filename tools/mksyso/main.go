// Command mksyso converts an .ico file into a Windows COFF resource object
// (.syso) with a single icon group (ID 1), so `go build` embeds the icon in
// the .exe without rc.exe/cvtres.exe. Usage: mksyso -ico f.ico -arch amd64 -o out.syso
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
)

type icon struct {
	w, h, colors, reserved byte
	planes, bpp            uint16
	data                   []byte
}

func parseICO(b []byte) ([]icon, error) {
	if len(b) < 6 || binary.LittleEndian.Uint16(b[2:]) != 1 {
		return nil, errors.New("not an .ico file")
	}
	n := int(binary.LittleEndian.Uint16(b[4:]))
	if n == 0 || len(b) < 6+16*n {
		return nil, errors.New("bad icon directory")
	}
	var out []icon
	for i := 0; i < n; i++ {
		e := b[6+16*i:]
		size := int(binary.LittleEndian.Uint32(e[8:]))
		off := int(binary.LittleEndian.Uint32(e[12:]))
		if off < 0 || size < 0 || off+size > len(b) {
			return nil, errors.New("icon entry out of range")
		}
		out = append(out, icon{e[0], e[1], e[2], e[3],
			binary.LittleEndian.Uint16(e[4:]), binary.LittleEndian.Uint16(e[6:]), b[off : off+size]})
	}
	return out, nil
}

// build returns a COFF object whose .rsrc section holds RT_ICON entries and one
// RT_GROUP_ICON (id 1), language 0x0409.
func build(icons []icon, arch string) ([]byte, error) {
	var machine, reloc uint16
	switch arch {
	case "amd64":
		machine, reloc = 0x8664, 3 // IMAGE_REL_AMD64_ADDR32NB
	case "arm64":
		machine, reloc = 0xAA64, 2 // IMAGE_REL_ARM64_ADDR32NB
	default:
		return nil, fmt.Errorf("unsupported arch %q", arch)
	}
	n := len(icons)
	// group payload
	var grp bytes.Buffer
	binary.Write(&grp, binary.LittleEndian, [3]uint16{0, 1, uint16(n)})
	for i, ic := range icons {
		grp.Write([]byte{ic.w, ic.h, ic.colors, ic.reserved})
		binary.Write(&grp, binary.LittleEndian, ic.planes)
		binary.Write(&grp, binary.LittleEndian, ic.bpp)
		binary.Write(&grp, binary.LittleEndian, uint32(len(ic.data)))
		binary.Write(&grp, binary.LittleEndian, uint16(i+1))
	}
	payloads := make([][]byte, 0, n+1)
	for _, ic := range icons {
		payloads = append(payloads, ic.data)
	}
	payloads = append(payloads, grp.Bytes())

	// layout
	rootSize := 16 + 2*8
	iconDir := 16 + n*8
	grpDir := 16 + 8
	langBase := rootSize + iconDir + grpDir
	dataEntBase := langBase + (n+1)*24
	rawBase := dataEntBase + (n+1)*16

	var s bytes.Buffer
	le := binary.LittleEndian
	dirHdr := func(entries int) {
		binary.Write(&s, le, [3]uint32{0, 0, 0})
		binary.Write(&s, le, [2]uint16{0, uint16(entries)})
	}
	ent := func(id uint32, off int, dir bool) {
		o := uint32(off)
		if dir {
			o |= 0x80000000
		}
		binary.Write(&s, le, [2]uint32{id, o})
	}
	dirHdr(2)
	ent(3, rootSize, true)
	ent(14, rootSize+iconDir, true)
	dirHdr(n)
	for i := 0; i < n; i++ {
		ent(uint32(i+1), langBase+i*24, true)
	}
	dirHdr(1)
	ent(1, langBase+n*24, true)
	for i := 0; i <= n; i++ {
		dirHdr(1)
		ent(0x0409, dataEntBase+i*16, false)
	}
	var relocs []uint32
	off := rawBase
	var raw bytes.Buffer
	for i, p := range payloads {
		relocs = append(relocs, uint32(s.Len()))
		binary.Write(&s, le, [4]uint32{uint32(off), uint32(len(p)), 0, 0})
		raw.Write(p)
		pad := (4 - len(p)%4) % 4
		raw.Write(make([]byte, pad))
		off += len(p) + pad
		_ = i
	}
	s.Write(raw.Bytes())

	const hdr = 20
	const shdr = 40
	secOff := hdr + shdr
	relOff := secOff + s.Len()
	symOff := relOff + len(relocs)*10
	var o bytes.Buffer
	binary.Write(&o, le, machine)
	binary.Write(&o, le, uint16(1))
	binary.Write(&o, le, uint32(0))
	binary.Write(&o, le, uint32(symOff))
	binary.Write(&o, le, uint32(1))
	binary.Write(&o, le, uint16(0))
	binary.Write(&o, le, uint16(0))
	name := [8]byte{'.', 'r', 's', 'r', 'c'}
	o.Write(name[:])
	binary.Write(&o, le, [2]uint32{0, 0}) // vsize, vaddr
	binary.Write(&o, le, uint32(s.Len()))
	binary.Write(&o, le, uint32(secOff))
	binary.Write(&o, le, uint32(relOff))
	binary.Write(&o, le, uint32(0))
	binary.Write(&o, le, uint16(len(relocs)))
	binary.Write(&o, le, uint16(0))
	binary.Write(&o, le, uint32(0x40000040|0x00300000)) // initialized data, read, align 4
	o.Write(s.Bytes())
	for _, r := range relocs {
		binary.Write(&o, le, r)
		binary.Write(&o, le, uint32(0)) // symbol index 0
		binary.Write(&o, le, reloc)
	}
	// section symbol
	o.Write(name[:])
	binary.Write(&o, le, uint32(0))
	binary.Write(&o, le, uint16(1)) // section 1
	binary.Write(&o, le, uint16(0))
	o.WriteByte(3) // IMAGE_SYM_CLASS_STATIC
	o.WriteByte(0)
	binary.Write(&o, le, uint32(4)) // empty string table
	return o.Bytes(), nil
}

func main() {
	ico := flag.String("ico", "", "input .ico")
	arch := flag.String("arch", "amd64", "amd64 or arm64")
	out := flag.String("o", "", "output .syso")
	flag.Parse()
	b, err := os.ReadFile(*ico)
	if err == nil {
		var icons []icon
		if icons, err = parseICO(b); err == nil {
			var obj []byte
			if obj, err = build(icons, *arch); err == nil {
				err = os.WriteFile(*out, obj, 0o644)
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mksyso:", err)
		os.Exit(1)
	}
}
