// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"testing"

	"tailscale.com/net/tsdial"
	"tailscale.com/tsd"
)

func TestProxyDNSModes(t *testing.T) {
	// An empty system has no DNS manager. Both proxy modes must require it,
	// while a host using the kernel's DNS configuration must not.
	for _, tt := range []struct{ stack, vpn, wantManager bool }{
		{false, false, false}, {true, false, true}, {false, true, true},
	} {
		err := configureProxyDNS(new(tsdial.Dialer), new(tsd.System), tt.stack, tt.vpn)
		if (err != nil) != tt.wantManager {
			t.Errorf("stack=%v vpn=%v: %v", tt.stack, tt.vpn, err)
		}
	}
}
