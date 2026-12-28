// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"sync"
	"time"
)

// afterIdle calls end, once, when extend has not been called for d. TailSocks:
// upstream's timer could be extended again once it had fired, by a packet that
// was just being copied, and forwardUDP then took the flow down a second time
// after another d. By then a new flow could have the same port, as netstack
// takes the peer's own where it can. Its record in the proxy map was removed,
// and the peer looked like a local app.
func afterIdle(d time.Duration, end func()) (extend func()) {
	var mu sync.Mutex
	ended := false
	t := time.AfterFunc(d, func() {
		mu.Lock()
		was := ended
		ended = true
		mu.Unlock()
		if !was {
			end()
		}
	})
	return func() {
		mu.Lock()
		defer mu.Unlock()
		if !ended {
			t.Reset(d)
		}
	}
}
