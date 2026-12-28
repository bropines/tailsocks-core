// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"net/netip"
	"testing"
)

func TestProxyUDPSender(t *testing.T) {
	defer func() { proxyPeerBehind.Store(nil); proxyUDPOpen.Store(nil) }()
	ap := netip.MustParseAddrPort
	a, b := netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("100.64.0.8")
	peers := map[string]netip.Addr{
		"tcp 127.0.0.1:1001": a, // a client that is peer a
		"udp 127.0.0.1:2001": a,
		"udp 127.0.0.1:2002": b,
	}
	behind := func(proto string, ipp netip.AddrPort) (netip.Addr, bool) {
		p, ok := peers[proto+" "+ipp.String()]
		return p, ok
	}
	open := false
	udpOpen := func() bool { return open }
	const onDevice, fromA = "127.0.0.1:1000", "127.0.0.1:1001"
	for _, tt := range []struct {
		client, sender string
		want           bool
	}{
		{onDevice, "127.0.0.1:2000", true},
		{onDevice, "127.0.0.1:2001", false},
		{fromA, "127.0.0.1:2001", true},
		{fromA, "127.0.0.1:2002", false},
		{fromA, "127.0.0.1:2000", false},
		{"192.168.1.5:1000", "192.168.1.5:2000", true},
	} {
		for _, st := range []struct {
			name        string
			guard, open bool
			want        bool
		}{
			{"on", true, false, tt.want}, {"switched off", true, true, true}, {"no guard", false, false, true},
		} {
			proxyPeerBehind.Store(nil)
			proxyUDPOpen.Store(nil)
			if st.guard {
				proxyPeerBehind.Store(&behind)
				proxyUDPOpen.Store(&udpOpen)
			}
			open = st.open
			if got := proxyUDPSender(ap(tt.client), ap(tt.sender)); got != st.want {
				t.Errorf("%s: client %s, sender %s: got %v, want %v", st.name, tt.client, tt.sender, got, st.want)
			}
		}
	}
}
