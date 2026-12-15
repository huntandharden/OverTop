package triage

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/huntandharden/OverTop/internal/platform"
)

func TestCollectAndVerify(t *testing.T) {
	prov := platform.New()
	defer prov.Close()
	dir := filepath.Join(t.TempDir(), "bundle")
	m, err := Collect(context.Background(), prov, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if !m.ReadOnly || m.Host == "" || m.StartedAt == "" || len(m.Files) < 5 {
		t.Fatalf("manifest: %+v", m)
	}
	if p, err := Verify(dir); err != nil || len(p) != 0 {
		t.Fatalf("clean bundle: %v %v", p, err)
	}
	if _, err := Collect(context.Background(), prov, dir, false); err == nil {
		t.Fatal("collected twice into the same bundle")
	}
	// Tamper, delete and add.
	if err := os.WriteFile(filepath.Join(dir, "processes.json"), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "extra.txt"), []byte("x"), 0o600)
	_ = os.Remove(filepath.Join(dir, "snapshot.json"))
	p, _ := Verify(dir)
	if len(p) != 3 {
		t.Fatalf("expected 3 problems, got %v", p)
	}
	if h, err := ManifestHash(dir); err != nil || len(h) != 64 {
		t.Fatalf("manifest hash %q %v", h, err)
	}
}
