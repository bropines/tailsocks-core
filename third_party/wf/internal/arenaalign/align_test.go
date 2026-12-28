// Added in TailSocks Desktop's copy of tailscale/wf. Same BSD-style
// license as the rest of the package, see ../../LICENSE.

package arenaalign

import (
	"testing"
	"unsafe"
)

func TestAlignIsPointerAlignment(t *testing.T) {
	var p *byte
	if Align != unsafe.Alignof(p) || Align&(Align-1) != 0 {
		t.Fatalf("Align = %d, want the pointer alignment %d", Align, unsafe.Alignof(p))
	}
}

func TestUp(t *testing.T) {
	for n := uintptr(0); n < 4*Align+3; n++ {
		got := Up(n)
		if got%Align != 0 || got < n || got-n >= Align {
			t.Fatalf("Up(%d) = %d: not the next multiple of %d", n, got, Align)
		}
	}
	// A bump allocator that advances by Up(length) from an aligned
	// start keeps every allocation aligned, whatever the lengths.
	next := uintptr(4096)
	for _, length := range []uintptr{1, 3, 7, 26, 2, 5, 13, 64, 9} {
		if next%Align != 0 {
			t.Fatalf("allocation at %d is not aligned to %d", next, Align)
		}
		next += Up(length)
	}
}
