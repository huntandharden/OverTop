//go:build !windows

package procmon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func (m *Monitor) startPlatformWatchers(ctx context.Context) {
	home, _ := os.UserHomeDir()
	fsDirs := []string{"/tmp", filepath.Join(home, "Downloads")}
	plistDirs := []string{
		filepath.Join(home, "Library/LaunchAgents"),
		"/Library/LaunchAgents",
		filepath.Join(home, "Library/Preferences"),
	}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.pollUnixDirs(ctx, fsDirs, CatFileSystem, "File")
	}()
	if runtime.GOOS != "darwin" {
		return
	}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.pollUnixDirs(ctx, plistDirs, CatRegistry, "Plist")
	}()
}

func (m *Monitor) pollUnixDirs(ctx context.Context, dirs []string, cat Category, prefix string) {
	state := make(map[string]time.Time)
	scan := func(emit bool) {
		seen := make(map[string]bool)
		for _, d := range dirs {
			entries, err := os.ReadDir(d)
			if err != nil {
				continue
			}
			for _, ent := range entries {
				if ent.IsDir() {
					continue
				}
				full := filepath.Join(d, ent.Name())
				if strings.Contains(full, "history.db") {
					continue
				}
				info, err := ent.Info()
				if err != nil {
					continue
				}
				seen[full] = true
				prevMod, existed := state[full]
				if !existed {
					state[full] = info.ModTime()
					if emit {
						m.record(cat, 0, prefix+"Watcher", prefix+"Create", full, "OBSERVED", fmt.Sprintf("Size=%d B", info.Size()), "directory", "snapshot-delta", 1200)
					}
				} else if !info.ModTime().Equal(prevMod) {
					state[full] = info.ModTime()
					if emit {
						m.record(cat, 0, prefix+"Watcher", prefix+"Modify", full, "OBSERVED", fmt.Sprintf("Size=%d B", info.Size()), "directory", "snapshot-delta", 1200)
					}
				}
			}
		}
		for old := range state {
			if !seen[old] {
				delete(state, old)
				if emit {
					m.record(cat, 0, prefix+"Watcher", prefix+"Delete", old, "OBSERVED", "Removed", "directory", "snapshot-delta", 1200)
				}
			}
		}
	}

	scan(false)
	ticker := time.NewTicker(1200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			scan(true)
		}
	}
}
