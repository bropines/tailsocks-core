// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack && !ts_omit_outboundproxy

package main

import (
	"net/netip"
	"testing"
)

// On Android the app's "proxy-udp open" lets the peers' datagrams through
// while the SOCKS5 port is closed to the tailnet, as before 52.
func TestUDPRelaysOffOnAndroid(t *testing.T) {
	old := udpRelaysOff
	t.Cleanup(func() { udpRelaysOff = old })
	fakePeers(t, map[string]netip.Addr{
		"tcp 127.0.0.1:1001": netip.MustParseAddr("100.64.0.7"),
		"udp 127.0.0.1:2001": netip.MustParseAddr("100.64.0.7"),
		"udp 127.0.0.1:2002": netip.MustParseAddr("100.64.0.8"),
	})
	closed := func(uint16) bool { return false } // the SOCKS5 port is closed to the tailnet
	proxyTailnetReach.Store(&closed)
	udpOpen := true // proxy-udp open
	open := func() bool { return udpOpen }
	proxyUDPOpen.Store(&open)
	r := &udpRelays{}
	r.socks.Store(1080)
	ap := netip.MustParseAddrPort

	for _, c := range [][2]string{
		{"127.0.0.1:1000", "127.0.0.1:2001"}, // a local client, a peer sends
		{"127.0.0.1:1001", "127.0.0.1:2002"}, // a peer's client, another peer sends
		{"127.0.0.1:1001", "127.0.0.1:2001"},
	} {
		for _, udpOpen = range []bool{true, false} {
			udpRelaysOff = true
			if got, want := r.sender(ap(c[0]), ap(c[1])), proxyUDPSender(ap(c[0]), ap(c[1])); got != want {
				t.Errorf("android, proxy-udp open %v: %v from %v: got %v, want %v as before 52", udpOpen, c[0], c[1], got, want)
			}
		}
	}
	udpOpen = true
	udpRelaysOff = false
	if r.sender(ap("127.0.0.1:1000"), ap("127.0.0.1:2001")) {
		t.Error("desktop: a peer's datagram passed while the SOCKS5 port is closed to the tailnet")
	}
	if r.peerAt.Load() != nil {
		t.Error("desktop: a refused datagram was noted")
	}
}
