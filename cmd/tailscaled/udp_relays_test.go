// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/health"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus/eventbustest"
)

func TestUDPRelays(t *testing.T) {
	ht := health.NewTracker(eventbustest.NewBus(t))
	ht.SetIPNState("Running", true)
	policy := filepath.Join(t.TempDir(), "policy")
	if err := os.WriteFile(policy, []byte("mode default\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	one, two := &udpRelays{prefix: filepath.Join(dir, "one.")}, &udpRelays{prefix: filepath.Join(dir, "two.")}
	a := newDesktopReach(t.Logf, policy, one, ht)
	open := func(r *udpRelays, port uint16) func() {
		t.Helper()
		closed, err := r.opened(localClient, port)
		if err != nil {
			t.Fatal(err)
		}
		return closed
	}
	asks(t, a, ipproto.UDP, 4100, true)

	// At once, without waiting for the policy to be read again.
	closeOwn, closeOther := open(one, 4100), open(two, 4200)
	asks(t, a, ipproto.UDP, 4100, false)
	asks(t, a, ipproto.UDP, 4200, false)
	asks(t, a, ipproto.UDP, 100, true) // only the end of a port's number
	asks(t, a, ipproto.TCP, 4100, true)

	// The port is used again before its last user is done.
	again := open(one, 4100)
	closeOwn()
	asks(t, a, ipproto.UDP, 4100, false)
	again()
	closeOther()
	asks(t, a, ipproto.UDP, 4100, true)
	asks(t, a, ipproto.UDP, 4200, true)

	// Without the folder no relay can open, and the tailnet reaches nothing.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := one.opened(localClient, 4300); err == nil {
		t.Error("a relay opened although the others cannot know it")
	}
	asks(t, a, ipproto.UDP, 4100, false)
	a.expire()
	asks(t, a, ipproto.TCP, 4100, false)
	waitReachWarning(t, "no folder", ht, true)
}

// Only a daemon's own relay for its own peers is open to them, and only while
// the policy opens its SOCKS5 proxy. "proxy-udp open" opens no port.
func TestUDPRelaysForPeers(t *testing.T) {
	ht := health.NewTracker(eventbustest.NewBus(t))
	ht.SetIPNState("Running", true)
	policy, dir := filepath.Join(t.TempDir(), "policy"), t.TempDir()
	one, two := &udpRelays{prefix: filepath.Join(dir, "one.")}, &udpRelays{prefix: filepath.Join(dir, "two.")}
	one.socks.Store(1080)
	two.socks.Store(1081)
	fakePeers(t, map[string]netip.Addr{"tcp " + peerClient.String(): netip.MustParseAddr("100.64.0.7")})
	const (
		open     = "mode default\nclose tcp 1081\n"
		closed   = open + "close tcp 1080\n"
		anyPeer  = "proxy-udp open\n"
		onStrict = "mode strict\nopen tcp 1080\n"
	)
	if err := os.WriteFile(policy, []byte(open), 0o600); err != nil {
		t.Fatal(err)
	}
	// Not t.Logf: after a damaged policy something still reads it at the end.
	a := newDesktopReach(logger.Discard, policy, one, ht)
	reach := func(port uint16) bool { return a.allow(ipproto.TCP, port) }
	proxyTailnetReach.Store(&reach)
	use := func(r *udpRelays, client net.Addr, port uint16) func() {
		t.Helper()
		done, err := r.opened(client, port)
		if err != nil {
			t.Fatal(err)
		}
		return done
	}
	use(one, localClient, 4100)
	done := use(one, peerClient, 4200)
	use(two, peerClient, 4300)
	for _, tt := range []struct {
		policy string
		peers  bool // the relay whose client is a peer
	}{
		{open, true}, {open + anyPeer, true},
		{closed, false}, {closed + anyPeer, false},
		{onStrict, false}, {onStrict + anyPeer, false},
		{"damaged\n", false}, {"mode default\nproxy-udp closed\n", false},
	} {
		if err := os.WriteFile(policy, []byte(tt.policy), 0o600); err != nil {
			t.Fatal(err)
		}
		a.expire()
		t.Logf("%q", tt.policy)
		asks(t, a, ipproto.UDP, 4100, false) // a local program's
		asks(t, a, ipproto.UDP, 4200, tt.peers)
		asks(t, a, ipproto.UDP, 4300, false) // another account's

		// Old flows to relays end, except those that strict mode would refuse
		// now although the proxy is open.
		closes := a.closes()
		stays := tt.peers || strings.HasPrefix(tt.policy, "mode strict")
		for port, want := range map[uint16]bool{4100: true, 4200: !stays, 4300: true, 5000: false, 100: false} {
			if got := closes(ipproto.UDP, port); got != want {
				t.Errorf("closes UDP port %d: %v, want %v", port, got, want)
			}
			if closes(ipproto.TCP, port) {
				t.Errorf("closes TCP port %d", port)
			}
		}
	}

	if err := os.WriteFile(policy, []byte(open), 0o600); err != nil {
		t.Fatal(err)
	}
	a.expire()
	asks(t, a, ipproto.UDP, 4200, true)
	// The port is used again before its last user is done.
	again := use(one, localClient, 4200)
	asks(t, a, ipproto.UDP, 4200, false)
	done()
	asks(t, a, ipproto.UDP, 4200, false)
	again()
	// Another account has the port, and the own relay is not cleaned up yet.
	use(one, peerClient, 4200)
	asks(t, a, ipproto.UDP, 4200, true)
	use(two, localClient, 4200)
	asks(t, a, ipproto.UDP, 4200, false)
}

// The addresses of two clients' TCP connections.
var (
	localClient = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50001}
	peerClient  = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50002}
)

// fakePeers replaces netstack's answers, such as "tcp 127.0.0.1:1", and
// forgets them and the policy at the end.
func fakePeers(t *testing.T, peers map[string]netip.Addr) {
	behind := func(proto string, ap netip.AddrPort) (netip.Addr, bool) {
		peer, ok := peers[proto+" "+ap.String()]
		return peer, ok
	}
	proxyPeerBehind.Store(&behind)
	t.Cleanup(func() {
		proxyPeerBehind.Store(nil)
		proxyUDPOpen.Store(nil)
		proxyTailnetReach.Store(nil)
	})
}
