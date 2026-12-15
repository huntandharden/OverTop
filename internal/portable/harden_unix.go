//go:build !windows

package portable

import (
	"fmt"
	"os"
)

// hardenSystemDataDir makes the root-owned service data directory non-writable for
// group and others, even if it pre-existed with looser permissions.
func hardenSystemDataDir(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	if err := os.Chown(dir, 0, 0); err != nil {
		return fmt.Errorf("chown %s: %w", dir, err)
	}
	return os.Chmod(dir, 0o755)
}
