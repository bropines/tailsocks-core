// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"sync/atomic"
	"testing"
	"time"
)

// A flow ends once it has been idle, and not again when a packet that was just
// being copied extends it after that.
func TestAfterIdle(t *testing.T) {
	const d = 100 * time.Millisecond
	var ends atomic.Int32
	ended := make(chan bool, 4)
	var extend func()
	ready := make(chan bool)
	extend = afterIdle(d, func() {
		<-ready
		ends.Add(1)
		extend() // as startPacketCopy does when it is just copying
		ended <- true
	})
	close(ready)
	for range 5 { // not idle
		time.Sleep(d / 4)
		extend()
	}
	if n := ends.Load(); n != 0 {
		t.Fatalf("ended %d times while it was extended", n)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("did not end")
	}
	extend()
	time.Sleep(3 * d)
	if n := ends.Load(); n != 1 {
		t.Errorf("ended %d times, want 1", n)
	}
}
