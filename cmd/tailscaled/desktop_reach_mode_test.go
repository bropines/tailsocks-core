// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

import (
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/health"
	"tailscale.com/types/ipproto"
	"tailscale.com/util/eventbus/eventbustest"
)

// With TUN, the warning that all ports are closed would be wrong. What
// netstack passes to localhost stays closed in both modes.
func TestReachForMode(t *testing.T) {
	for _, netstackOnly := range []bool{true, false} {
		ht := health.NewTracker(eventbustest.NewBus(t))
		ht.SetIPNState("Running", true)
		relays := &udpRelays{prefix: filepath.Join(t.TempDir(), "one.")}
		a := reachForMode(netstackOnly, t.Logf, "", relays, ht)
		for _, port := range []uint16{22, 5555, remoteManagementPort} {
			asks(t, a, ipproto.TCP, port, false)
			asks(t, a, ipproto.UDP, port, false)
		}
		if netstackOnly { // CONTROL: here the warning is true
			waitReachWarning(t, "without TUN", ht, true)
			continue
		}
		time.Sleep(500 * time.Millisecond) // the warning comes from a goroutine
		if ht.IsUnhealthy(reachWarnable) {
			t.Error("with TUN there is a warning that all ports are closed")
		}
	}
}
