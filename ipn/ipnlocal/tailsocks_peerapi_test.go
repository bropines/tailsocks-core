// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"net/netip"
	"runtime"
	"testing"

	"tailscale.com/tsd"
)

// Without a TUN peerapi must not be at the addresses of this computer. It asks
// skipKernelListener first, so that nothing listens if this fails.
func TestPeerAPIWithoutTUNDoesNotListen(t *testing.T) {
	b := newTestLocalBackend(t)
	if !b.sys.IsNetstack() {
		t.Fatal("the test's engine has a TUN")
	}
	ps := &peerAPIServer{b: b}
	if !ps.skipKernelListener() {
		t.Fatal("peerapi listens at all addresses")
	}
	ip := netip.MustParseAddr("100.64.1.2")
	ln, err := ps.listen(ip, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, ok := ln.(*fakePeerAPIListener); !ok {
		t.Errorf("it listens at %v", ln.Addr())
	}

	// The control, which listens nowhere: with a TUN it is as upstream.
	withTUN := &peerAPIServer{b: &LocalBackend{sys: tsd.NewSystem()}}
	if upstream := runtime.GOOS == "android"; withTUN.skipKernelListener() != upstream && runtime.GOOS != "freebsd" {
		t.Errorf("with a TUN the listener is left out: %v", !upstream)
	}
}
