//go:build !windows

package portable

import "os"

func checkElevated() bool {
	return os.Geteuid() == 0
}
