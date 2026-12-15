package service

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// copyProtected copies src into dstDir/name so that a privileged service never
// executes a binary from a location a standard user can replace (portable
// folders, Downloads, %TEMP%). The copy is written to a temporary file in the
// destination and renamed into place; symlinks are refused on both ends.
// dstDir itself must live under an administrator-only parent (Program Files,
// /Library/Application Support); callers are responsible for choosing it.
func copyProtected(src, dstDir, name string) (string, error) {
	st, err := os.Lstat(src)
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", src, err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", src)
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return "", fmt.Errorf("create %s: %w", dstDir, err)
	}
	if d, err := os.Lstat(dstDir); err != nil || !d.IsDir() {
		return "", fmt.Errorf("%s is not a directory", dstDir)
	}
	dst := filepath.Join(dstDir, name)
	if d, err := os.Lstat(dst); err == nil && !d.Mode().IsRegular() {
		return "", fmt.Errorf("refusing to replace non-regular file %s", dst)
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(dstDir, name+".new-*")
	if err != nil {
		return "", fmt.Errorf("write %s: %w", dstDir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		cleanup()
		return "", err
	}
	if err := tmp.Chmod(0o755); err != nil && os.PathSeparator != '\\' {
		tmp.Close()
		cleanup()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return "", err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		cleanup()
		return "", fmt.Errorf("install %s: %w", dst, err)
	}
	return dst, nil
}
