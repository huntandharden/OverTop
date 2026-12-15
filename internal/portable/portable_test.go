package portable

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPortableResolveAndConfigRoundtrip(t *testing.T) {
	tmp := t.TempDir()
	env, err := Resolve(true, tmp)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if env.Mode != ModePortable {
		t.Fatalf("expected ModePortable, got %s", env.Mode)
	}
	if env.ConfigPath != filepath.Join(tmp, "config.toml") {
		t.Fatalf("unexpected ConfigPath: %s", env.ConfigPath)
	}

	cfg, err := LoadOrInitConfig(env.ConfigPath)
	if err != nil {
		t.Fatalf("LoadOrInitConfig failed: %v", err)
	}
	if !cfg.Governor.DryRun {
		t.Fatalf("expected safe dry_run=true by default")
	}

	cfg.Governor.HighCPUPercent = 77.5
	if err := SaveConfig(env.ConfigPath, cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	reloaded, err := LoadOrInitConfig(env.ConfigPath)
	if err != nil {
		t.Fatalf("reload config failed: %v", err)
	}
	if reloaded.Governor.HighCPUPercent != 77.5 {
		t.Fatalf("expected HighCPUPercent=77.5, got %v", reloaded.Governor.HighCPUPercent)
	}
}

func FuzzLoadConfig(f *testing.F) {
	f.Add([]byte("[general]\nlanguage = \"tr\"\n"))
	f.Add([]byte("\x00\xff[[[["))
	f.Fuzz(func(t *testing.T, b []byte) {
		p := filepath.Join(t.TempDir(), "config.toml")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Skip()
		}
		_, _ = LoadOrInitConfig(p) // malformed input must return an error or defaults, never panic
	})
}
