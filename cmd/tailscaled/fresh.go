// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"sync/atomic"
	"time"
)

// TailSocks: how old what the datapath remembers of a file of the app is (the
// tailnet-reach policy, remote management's switch).
//
// It is not counted by the wall clock. Once that was set back, what had been
// read before passed for new until the clock got there again, for as long as
// it had been set back, and closing a proxy to the tailnet did nothing. The
// monotonic clock may stop while the device sleeps, so after that the last
// read still counts for at most what was left of its time.

var freshBase = time.Now()

// freshNow is the time on the monotonic clock since the process started, and
// never 0, which stands for "not yet".
func freshNow() int64 { return int64(time.Since(freshBase)) + 1 }

// fresh reports whether what was read at readAt, a freshNow from before the
// read, is younger than ttl. A time that is still to come is not.
func fresh(readAt *atomic.Int64, ttl time.Duration) bool {
	at := readAt.Load()
	age := freshNow() - at
	return at != 0 && age >= 0 && age < int64(ttl)
}
