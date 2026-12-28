// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
)

// Who owns an address: the tailnet also when the device cannot be reached,
// never an exit node, and nobody can tell without the network map.
func TestTailnetAddr(t *testing.T) {
	b := newTestLocalBackend(t)
	check := func(when, ip string, wantIn, wantKnown bool) {
		t.Helper()
		in, known := b.TailnetAddr(netip.MustParseAddr(ip))
		if in != wantIn || known != wantKnown {
			t.Errorf("%s: %s: in %v, known %v; want %v, %v", when, ip, in, known, wantIn, wantKnown)
		}
	}
	node := func(id tailcfg.NodeID, expired bool, ip string, routes ...string) tailcfg.NodeView {
		n := &tailcfg.Node{
			ID: id, Key: key.NewNode().Public(), HomeDERP: 1,
			Addresses: []netip.Prefix{netip.MustParsePrefix(ip + "/32")},
		}
		n.AllowedIPs = append(n.AllowedIPs, n.Addresses...)
		for _, r := range routes {
			n.AllowedIPs = append(n.AllowedIPs, netip.MustParsePrefix(r))
		}
		if expired {
			n.KeyExpiry, n.Expired = time.Now().Add(-time.Hour), true
		}
		return n.View()
	}
	self := &tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}
	nm := &netmap.NetworkMap{SelfNode: self.View(), Peers: []tailcfg.NodeView{
		node(2, false, "100.64.0.2", "0.0.0.0/0", "::/0"),
		node(3, false, "100.64.0.3", "192.168.3.0/24", "100.64.0.33/32"),
		node(4, true, "100.64.0.4", "192.168.4.0/24", "100.64.0.44/32", "0.0.0.0/0"),
	}}

	check("at start", "192.168.9.1", false, false)
	check("at start", "100.64.0.2", false, false)
	b.currentNode().SetNetMap(nm)
	check("before the prefs", "192.168.3.1", false, false)

	for _, accept := range []bool{true, false} {
		when := "without subnet routes"
		if accept {
			when = "with subnet routes"
		}
		b.currentNode().updateRouteManagerPrefs(routePrefs{ExitNodeID: "exit", ExitNodeSelected: true, RouteAll: accept})
		for _, ip := range []string{"100.100.100.100", "100.64.0.1", "100.64.0.2", "100.64.0.3", "100.64.0.33", "100.64.0.4", "100.64.0.44"} {
			check(when, ip, true, true)
		}
		for _, ip := range []string{"100.64.0.5", "192.168.9.1", "1.1.1.1", "2001:db8::1"} {
			check(when, ip, false, true)
		}
		check(when, "192.168.3.1", accept, true)
		check(when, "192.168.4.1", accept, true) // its router has expired
	}

	b.currentNode().SetNetMap(nil)
	check("the map is gone", "192.168.9.1", false, false)
}

// With the exit node in the map as the default route, an address beside it is
// still not the tailnet's.
func TestTailnetAddrWithExitRoute(t *testing.T) {
	b := newTestLocalBackend(t)
	exit := &tailcfg.Node{
		ID: 2, StableID: "exit", Key: key.NewNode().Public(), HomeDERP: 1,
		Addresses:  []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("0.0.0.0/0")},
	}
	self := &tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}
	b.currentNode().SetNetMap(&netmap.NetworkMap{SelfNode: self.View(), Peers: []tailcfg.NodeView{exit.View()}})
	b.currentNode().updateRouteManagerPrefs(routePrefs{ExitNodeID: "exit", ExitNodeSelected: true, RouteAll: true})
	ip := netip.MustParseAddr("100.90.0.9")
	if !b.RoutedByTailscale(ip) {
		t.Fatal("the exit node's route is missing, this shows nothing")
	}
	if in, known := b.TailnetAddr(ip); in || !known {
		t.Errorf("in %v, known %v", in, known)
	}
}

// The backend tells the guard about each change of the network map.
func TestExitAllowFollowsTheNetworkMap(t *testing.T) {
	b := newTestLocalBackend(t)
	ip := netip.MustParseAddr("100.90.0.9")
	g := &tsdial.ExitGuard{Allow: []netip.Prefix{netip.MustParsePrefix("100.90.0.0/16")}}
	b.dialer.ExitGuard = g
	g.SetTailnet(b.TailnetAddr)
	g.SetPrefs(true, false)
	self := &tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}
	b.currentNode().SetNetMap(&netmap.NetworkMap{SelfNode: self.View()})
	b.currentNode().updateRouteManagerPrefs(routePrefs{ExitNodeSelected: true})

	near, far := net.Pipe()
	defer far.Close()
	c, err := g.Track(near, ip)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	peer := &tailcfg.Node{
		ID: 2, Key: key.NewNode().Public(), HomeDERP: 1,
		Addresses: []netip.Prefix{netip.PrefixFrom(ip, 32)}, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ip, 32)},
	}
	b.mu.Lock()
	b.setNetMapLocked(&netmap.NetworkMap{SelfNode: self.View(), Peers: []tailcfg.NodeView{peer.View()}})
	b.mu.Unlock()
	far.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := far.Read(make([]byte, 1)); err == nil || err.Error() != "EOF" {
		t.Errorf("the direct connection to what is a peer now: %v, want it closed", err)
	}
}
