//go:build windows

package procmon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func (m *Monitor) startPlatformWatchers(ctx context.Context) {
	// 1. Real-time Win32 ReadDirectoryChangesW watchers on active user & temp roots
	watchDirs := uniqueExistingDirs([]string{
		os.TempDir(),
		os.Getenv("APPDATA"),
		filepath.Join(os.Getenv("USERPROFILE"), "Downloads"),
		filepath.Join(os.Getenv("USERPROFILE"), "Desktop"),
	})
	for _, dir := range watchDirs {
		d := dir
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.watchDirectoryWin32(ctx, d)
		}()
	}

	// 2. Real-time Windows Registry watcher across persistence & security keys
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.pollWindowsRegistryChanges(ctx)
	}()
}

func (m *Monitor) watchDirectoryWin32(ctx context.Context, rootDir string) {
	p16, err := syscall.UTF16PtrFromString(rootDir)
	if err != nil {
		return
	}
	hDir, err := windows.CreateFile(
		p16,
		windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return
	}
	// A synchronous ReadDirectoryChanges holds the file object, so CloseHandle from another
	// goroutine would block behind it forever. Cancel the pending read first and close the
	// handle only once the read loop has exited. The cancel repeats until then because a
	// cancel issued before the read starts is lost.
	done := make(chan struct{})
	defer func() {
		close(done)
		_ = windows.CloseHandle(hDir)
	}()
	go func() {
		<-ctx.Done()
		for {
			_ = windows.CancelIoEx(hDir, nil)
			select {
			case <-done:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()

	selfExe, _ := os.Executable()
	selfDirLower := strings.ToLower(filepath.Dir(selfExe))
	buf := make([]byte, 32*1024)

	for {
		if ctx.Err() != nil {
			return
		}
		var bytesReturned uint32
		err := windows.ReadDirectoryChanges(
			hDir,
			&buf[0],
			uint32(len(buf)),
			true,
			windows.FILE_NOTIFY_CHANGE_FILE_NAME|
				windows.FILE_NOTIFY_CHANGE_DIR_NAME|
				windows.FILE_NOTIFY_CHANGE_LAST_WRITE|
				windows.FILE_NOTIFY_CHANGE_CREATION,
			&bytesReturned,
			nil,
			0,
		)
		if err != nil || bytesReturned == 0 {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(300 * time.Millisecond)
			continue
		}

		offset := uint32(0)
		for offset+12 <= bytesReturned {
			nextEntry := *(*uint32)(unsafe.Pointer(&buf[offset]))
			action := *(*uint32)(unsafe.Pointer(&buf[offset+4]))
			nameBytes := *(*uint32)(unsafe.Pointer(&buf[offset+8]))
			if offset+12+nameBytes <= bytesReturned && nameBytes >= 2 {
				u16 := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[offset+12])), int(nameBytes/2))
				relPath := windows.UTF16ToString(u16)
				fullPath := filepath.Join(rootDir, relPath)
				lowerFull := strings.ToLower(fullPath)
				// Ignore OverTop's own SQLite WAL churn to avoid feedback loops
				if !strings.Contains(lowerFull, "history.db") && (selfDirLower == "" || !strings.HasPrefix(lowerFull, selfDirLower)) {
					op := mapFileNotifyAction(action)
					m.record(CatFileSystem, 0, "FileSystem", op, fullPath, "OBSERVED", "Win32 DirectoryChange", "directory", "notification", 0)
				}
			}
			if nextEntry == 0 {
				break
			}
			offset += nextEntry
		}
	}
}

func mapFileNotifyAction(action uint32) string {
	switch action {
	case windows.FILE_ACTION_ADDED:
		return "CreateFile"
	case windows.FILE_ACTION_REMOVED:
		return "DeleteFile"
	case windows.FILE_ACTION_MODIFIED:
		return "WriteFile"
	case windows.FILE_ACTION_RENAMED_OLD_NAME:
		return "RenameFile (Old)"
	case windows.FILE_ACTION_RENAMED_NEW_NAME:
		return "RenameFile (New)"
	default:
		return "FileChange"
	}
}

type watchedRegKey struct {
	label string
	root  registry.Key
	path  string
}

var procmonRegKeys = []watchedRegKey{
	{"HKCU\\...\\Run", registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`},
	{"HKCU\\...\\RunOnce", registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
	{"HKCU\\Environment", registry.CURRENT_USER, `Environment`},
	{"HKCU\\...\\Internet Settings", registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`},
	{"HKLM\\...\\Run", registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\Run`},
	{"HKLM\\...\\RunOnce", registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
}

func (m *Monitor) pollWindowsRegistryChanges(ctx context.Context) {
	snapshots := make(map[string]map[string]string)
	for _, wk := range procmonRegKeys {
		snapshots[wk.label] = readRegKeyValues(wk.root, wk.path)
	}

	ticker := time.NewTicker(1200 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, wk := range procmonRegKeys {
				curr := readRegKeyValues(wk.root, wk.path)
				prev := snapshots[wk.label]
				for k, v := range curr {
					oldV, existed := prev[k]
					fullKey := wk.label + `\` + k
					if !existed {
						m.record(CatRegistry, 0, "Registry", "RegSetValue (New)", fullKey, "OBSERVED", fmt.Sprintf("Data=%s", v), "registry", "snapshot-delta", 1200)
					} else if oldV != v {
						m.record(CatRegistry, 0, "Registry", "RegSetValue (Modified)", fullKey, "OBSERVED", fmt.Sprintf("%s -> %s", oldV, v), "registry", "snapshot-delta", 1200)
					}
				}
				for k, oldV := range prev {
					if _, exists := curr[k]; !exists {
						fullKey := wk.label + `\` + k
						m.record(CatRegistry, 0, "Registry", "RegDeleteValue", fullKey, "OBSERVED", fmt.Sprintf("Previous=%s", oldV), "registry", "snapshot-delta", 1200)
					}
				}
				snapshots[wk.label] = curr
			}
		}
	}
}

func readRegKeyValues(root registry.Key, path string) map[string]string {
	out := make(map[string]string)
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return out
	}
	defer k.Close()

	names, _ := k.ReadValueNames(-1)
	for _, n := range names {
		if s, _, err := k.GetStringValue(n); err == nil {
			out[n] = s
			continue
		}
		if iv, _, err := k.GetIntegerValue(n); err == nil {
			out[n] = fmt.Sprintf("0x%x", iv)
		}
	}
	return out
}

func uniqueExistingDirs(cands []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, c := range cands {
		if c == "" {
			continue
		}
		clean := filepath.Clean(c)
		low := strings.ToLower(clean)
		if seen[low] {
			continue
		}
		if st, err := os.Stat(clean); err == nil && st.IsDir() {
			seen[low] = true
			out = append(out, clean)
		}
	}
	return out
}
