//go:build !windows

package dump

import "os"

func writeDump(f *os.File, pid uint32, kind Kind) error { return ErrUnsupported }
