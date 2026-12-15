package darwin

import (
	"testing"
	"unsafe"
)

func TestBSDProcessLayout(t *testing.T) {
	var b procBsdInfo
	if unsafe.Sizeof(b) != 136 || unsafe.Offsetof(b.UID) != 20 || unsafe.Offsetof(b.Name) != 64 || unsafe.Offsetof(b.StartTvSec) != 120 {
		t.Fatal("unexpected proc_bsdinfo layout")
	}
}
