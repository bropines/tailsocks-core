// Added in TailSocks Desktop's copy of tailscale/wf. Same BSD-style
// license as the rest of the package, see ../../LICENSE.

// Package arenaalign holds the alignment arithmetic of the wf arena,
// apart from its Windows-only allocator so that it can be tested on
// any OS.
package arenaalign

import "unsafe"

// Align is the alignment of every arena allocation: that of a
// pointer (8 on amd64 and arm64). The runtime's write barrier throws
// "bulkBarrierPreWrite: unaligned arguments" when a struct with
// pointers is copied to an address that is not a multiple of it.
const Align = unsafe.Alignof(uintptr(0))

// Up rounds n up to the next multiple of Align.
func Up(n uintptr) uintptr {
	return (n + Align - 1) &^ (Align - 1)
}
