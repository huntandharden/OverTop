package main

import (
	"bytes"
	"debug/pe"
	"os"
	"testing"
)

func TestBuildProducesRsrcObject(t *testing.T) {
	b, err := os.ReadFile("../../packaging/icons/overtop.ico")
	if err != nil {
		t.Skip(err)
	}
	icons, err := parseICO(b)
	if err != nil || len(icons) == 0 {
		t.Fatal(err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		obj, err := build(icons, arch)
		if err != nil {
			t.Fatal(err)
		}
		f, err := pe.NewFile(bytes.NewReader(obj))
		if err != nil {
			t.Fatalf("%s: %v", arch, err)
		}
		if len(f.Sections) != 1 || f.Sections[0].Name != ".rsrc" || int(f.Sections[0].NumberOfRelocations) != len(icons)+1 {
			t.Fatalf("%s: unexpected sections %+v", arch, f.Sections)
		}
	}
	if _, err := build(icons, "mips"); err == nil {
		t.Fatal("unsupported arch accepted")
	}
	if _, err := parseICO([]byte("nope")); err == nil {
		t.Fatal("bad ico accepted")
	}
}
