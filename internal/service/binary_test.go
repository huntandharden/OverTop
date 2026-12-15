package service

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCopyProtected(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "otop")
	if err := os.WriteFile(src, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(tmp, "prot", "bin")
	dst, err := copyProtected(src, dir, "otop")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "v1" {
		t.Fatalf("content %q", b)
	}
	// Re-install replaces the file and leaves no temp files behind.
	_ = os.WriteFile(src, []byte("v2"), 0o755)
	if _, err := copyProtected(src, dir, "otop"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "v2" {
		t.Fatalf("not replaced: %q", b)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
	if runtime.GOOS != "windows" {
		// A symlink planted at the destination must be refused, not followed.
		_ = os.Remove(dst)
		_ = os.Symlink(src, dst)
		if _, err := copyProtected(src, dir, "otop"); err == nil {
			t.Fatal("symlink destination accepted")
		}
		// A symlink source must be refused.
		link := filepath.Join(tmp, "link")
		_ = os.Symlink(src, link)
		if _, err := copyProtected(link, dir, "x"); err == nil {
			t.Fatal("symlink source accepted")
		}
	}
	if _, err := copyProtected(tmp, dir, "x"); err == nil {
		t.Fatal("directory source accepted")
	}
}
