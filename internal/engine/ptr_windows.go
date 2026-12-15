//go:build windows

package engine

import "unsafe"

func syscallPointer(p *uint16) unsafe.Pointer {
	return unsafe.Pointer(p)
}
