// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// High word is the service port; low word is the inner IP packet budget.
// Read on demand for TailShare handshakes only. The app publishes by
// atomic rename. No signals, timers, or extra network monitor events on
// listener changes. Bound repeated SYN reads, including retransmissions.
func sharePathReader(path string) func() uint32 {
	var mu sync.Mutex
	var until time.Time
	var cached uint32
	return func() uint32 {
		mu.Lock()
		defer mu.Unlock()
		if now := time.Now(); !now.Before(until) {
			cached = loadSharePath(path)
			until = now.Add(100 * time.Millisecond)
		}
		return cached
	}
}

func loadSharePath(path string) uint32 {
	var port, mtu uint16
	data, err := os.ReadFile(path)
	if err == nil {
		_, err = fmt.Sscan(string(data), &port, &mtu)
	}
	if err != nil || port == 0 || mtu < 576 || mtu >= 1360 {
		return 0
	}
	// Budget 80 bytes for WireGuard over IPv6/UDP, plus 40 bytes of
	// headroom for padding and encapsulation. WSA eth0 1280 -> 1160.
	return uint32(port)<<16 | uint32(mtu-120)
}
