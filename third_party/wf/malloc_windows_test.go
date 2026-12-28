// Added in TailSocks Desktop's copy of tailscale/wf. Same BSD-style
// license as the rest of the package, see LICENSE.

package wf

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/tailscale/wf/internal/arenaalign"
)

func aligned(p unsafe.Pointer) bool {
	return uintptr(p)%arenaalign.Align == 0
}

// Without alignment in Alloc, the allocation after an odd size is
// unaligned.
func TestArenaAlignedAfterOddSizes(t *testing.T) {
	var a arena
	defer a.Dispose()
	sizes := []uintptr{1, 3, 26, 7, 2, 5, 14, 9, 4093, 1, 6, slabSize, 3}
	for i := 0; i < 50; i++ {
		for _, n := range sizes {
			p := a.Alloc(n)
			if !aligned(p) {
				t.Fatalf("Alloc(%d) = %#x, not aligned to %d", n, uintptr(p), arenaalign.Align)
			}
			// The whole range is ours and zeroed.
			b := unsafe.Slice((*byte)(p), n)
			for j := range b {
				if b[j] != 0 {
					t.Fatalf("Alloc(%d): byte %d is %d, want 0", n, j, b[j])
				}
				b[j] = 0xff
			}
		}
	}
	for _, s := range a.slabs {
		if s%arenaalign.Align != 0 {
			t.Fatalf("slab %#x is not aligned", s)
		}
	}
}

// The crash on Windows: toFilter0 copies an fwpmFilter0 (it has
// pointers) into arena memory after odd-sized names, blobs and AppIDs.
// With the GC's write barrier on, an unaligned copy throws
// "bulkBarrierPreWrite: unaligned arguments" and kills the process.
func TestToFilter0UnderGC(t *testing.T) {
	lt := layerTypes{
		LayerALEAuthConnectV4: fieldTypes{
			FieldALEAppID:     typeString,
			FieldIPRemotePort: typeUint16,
			FieldFlags:        typeUint32,
		},
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				runtime.GC()
			}
		}
	}()
	defer func() {
		close(stop)
		wg.Wait()
	}()

	for i := 0; i < 3000; i++ {
		var a arena
		var conds []*Match
		for k := 0; k < 1+i%4; k++ {
			app := fmt.Sprintf(`\device\harddiskvolume3\%s\app%d.exe`, strings.Repeat("x", (i+k)%11), k)
			conds = append(conds,
				&Match{Field: FieldALEAppID, Op: MatchTypeEqual, Value: app},
				&Match{Field: FieldIPRemotePort, Op: MatchTypeEqual, Value: uint16(53 + k)},
				&Match{Field: FieldFlags, Op: MatchTypeFlagsNoneSet, Value: ConditionFlagIsLoopback})
		}
		r := &Rule{
			ID:           RuleID{Data1: uint32(i)},
			Name:         strings.Repeat("n", 1+i%7),
			Description:  strings.Repeat("d", i%5),
			Layer:        LayerALEAuthConnectV4,
			Weight:       uint64(i),
			Conditions:   conds,
			Action:       ActionBlock,
			ProviderData: make([]byte, i%9),
		}
		// An odd-sized blob first, as a previous rule's data would.
		a.Alloc(uintptr(1 + i%7))
		f, err := toFilter0(&a, r, lt)
		if err != nil {
			a.Dispose()
			t.Fatal(err)
		}
		if !aligned(unsafe.Pointer(f)) || (f.FilterConditions != nil && !aligned(unsafe.Pointer(f.FilterConditions))) {
			a.Dispose()
			t.Fatalf("rule %d: filter %p or conditions %p not aligned", i, f, f.FilterConditions)
		}
		if f.NumFilterConditions != uint32(len(conds)) || f.Weight.Type != dataTypeUint64 {
			a.Dispose()
			t.Fatalf("rule %d: filter not filled: %+v", i, *f)
		}
		a.Dispose()
	}
}
