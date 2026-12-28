// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netmon

import "testing"

// Neither tunnel may become the interface that our sockets are bound to.
func TestTunnelNames(t *testing.T) {
	for name, want := range map[string]bool{
		"TailSocks": true, "tailsocks0": true,
		"Tailscale": true, "tailscale0": true,
		"Ethernet": false, "en0": false,
	} {
		if got := isTailscaleInterface(name, nil); got != want {
			t.Errorf("isTailscaleInterface(%q) = %v", name, got)
		}
	}
}
