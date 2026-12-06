// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack && !ts_omit_outboundproxy

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// A datagram from a peer, or for a client that is one, needs an open proxy,
// also when the comparison of the two is switched off.
func TestUDPFromPeers(t *testing.T) {
	ap := netip.MustParseAddrPort
	a, b := netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("100.64.0.8")
	fakePeers(t, map[string]netip.Addr{
		"tcp 127.0.0.1:1001": a,
		"udp 127.0.0.1:2001": a,
		"udp 127.0.0.1:2002": b,
	})
	open, anyPeer := false, false
	reach := func(port uint16) bool { return open && port == 1080 }
	proxyTailnetReach.Store(&reach)
	udpOpen := func() bool { return anyPeer }
	proxyUDPOpen.Store(&udpOpen)
	r := &udpRelays{}
	r.socks.Store(1080)
	const local, fromA = "127.0.0.1:1000", "127.0.0.1:1001"
	for _, tt := range []struct {
		client, sender        string
		closed, open, anyPeer bool // what is expected; anyPeer is with an open proxy
	}{
		{local, "127.0.0.1:2000", true, true, true},
		{local, "127.0.0.1:2001", false, false, true},
		{fromA, "127.0.0.1:2001", false, true, true},
		{fromA, "127.0.0.1:2002", false, false, true},
		{fromA, "127.0.0.1:2000", false, false, true},
	} {
		for _, st := range []struct {
			name                string
			open, anyPeer, want bool
		}{
			{"closed", false, false, tt.closed},
			{"closed, any peer", false, true, tt.closed},
			{"open", true, false, tt.open},
			{"open, any peer", true, true, tt.anyPeer},
		} {
			open, anyPeer = st.open, st.anyPeer
			if got := r.sender(ap(tt.client), ap(tt.sender)); got != st.want {
				t.Errorf("%s: client %s, sender %s: got %v, want %v", st.name, tt.client, tt.sender, got, st.want)
			}
		}
	}
}

type addrConn struct {
	net.Conn
	remote net.Addr
	closed *bool
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }
func (c addrConn) Close() error         { *c.closed = true; return nil }

// The proxy is closed to the tailnet between the check of a peer's datagram
// and the dial for it: the dial must still not reach this computer.
func TestUDPDialAfterAPeer(t *testing.T) {
	fakePeers(t, map[string]netip.Addr{"tcp 127.0.0.1:1001": netip.MustParseAddr("100.64.0.7"), "udp 127.0.0.1:2001": netip.MustParseAddr("100.64.0.7")})
	open := true
	reach := func(uint16) bool { return open }
	proxyTailnetReach.Store(&reach)
	r := &udpRelays{}
	r.socks.Store(1080)
	closed := false
	dial := r.guardDial(func(_ context.Context, network, addr string) (net.Conn, error) {
		return addrConn{remote: net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr)), closed: &closed}, nil
	})
	check := func(when, network, addr string, want error) {
		t.Helper()
		closed = false
		if _, err := dial(context.Background(), network, addr); !errors.Is(err, want) || closed != (want != nil) {
			t.Errorf("%s: %s to %s: %v, closed %v, want %v", when, network, addr, err, closed, want)
		}
	}
	const here = "127.0.0.1:5000"
	r.sender(netip.MustParseAddrPort("127.0.0.1:1000"), netip.MustParseAddrPort("127.0.0.1:2000"))
	check("only local clients", "udp", here, nil)

	if !r.sender(netip.MustParseAddrPort("127.0.0.1:1001"), netip.MustParseAddrPort("127.0.0.1:2001")) {
		t.Fatal("the peer's own datagram is refused")
	}
	open = false
	check("closed", "udp", here, errProxyLoopback)
	check("closed", "udp", "[::1]:5000", errProxyLoopback)
	check("closed", "tcp", here, nil)
	check("closed", "udp", "192.168.1.5:5000", nil)

	// A refused datagram does not prolong it.
	past := time.Now().Add(-peerUDPGuard)
	r.peerAt.Store(&past)
	if r.sender(netip.MustParseAddrPort("127.0.0.1:1001"), netip.MustParseAddrPort("127.0.0.1:2001")) {
		t.Error("a peer's datagram passes although the proxy is closed")
	}
	check("a minute later", "udp", here, nil)
}
