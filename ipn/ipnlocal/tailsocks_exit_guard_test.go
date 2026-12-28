// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"net/netip"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
)

// The guard follows the backend: the exit node in the prefs, and its route in
// the network map, through each way the route is lost.
func TestExitGuardFollowsTheBackend(t *testing.T) {
	b := newTestLocalBackend(t)
	g := &tsdial.ExitGuard{}
	b.dialer.ExitGuard = g
	g.SetRoutes(b.RoutedByTailscale, b.ExitRouteUp)

	public := netip.MustParseAddr("1.1.1.1")
	peerIP := netip.MustParseAddr("100.64.0.2")
	exit := func(expired bool) tailcfg.NodeView {
		n := &tailcfg.Node{
			ID: 2, StableID: "exit", Key: key.NewNode().Public(), HomeDERP: 1,
			Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)},
			AllowedIPs: []netip.Prefix{
				netip.PrefixFrom(peerIP, 32),
				netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
			},
		}
		if expired {
			n.KeyExpiry = time.Now().Add(-time.Hour)
			n.Expired = true
		}
		return n.View()
	}
	setPeers := func(peers ...tailcfg.NodeView) {
		self := &tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}
		b.currentNode().SetNetMap(&netmap.NetworkMap{SelfNode: self.View(), Peers: peers})
		b.currentNode().updateRouteManagerPrefs(routePrefs{ExitNodeID: "exit", ExitNodeSelected: true})
	}
	edit := func(id tailcfg.StableNodeID) {
		t.Helper()
		if _, err := b.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{ExitNodeID: id}, ExitNodeIDSet: true}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when string, allowed bool) {
		t.Helper()
		if err := g.CheckDial(public); (err == nil) != allowed {
			t.Errorf("%s: CheckDial = %v, want allowed %v", when, err, allowed)
		}
	}

	want("before any prefs", false)

	edit("exit")
	if !g.Enforcing() {
		t.Fatal("an exit node in the prefs is not enforced")
	}
	want("before the network map", false)

	setPeers(exit(false))
	if !g.ExitRouteUp() {
		t.Fatal("the exit node's route is not seen")
	}
	want("exit node up", true)

	setPeers(exit(true))
	if g.ExitRouteUp() {
		t.Error("an expired exit node counts as up")
	}
	want("exit node's key expired", false)

	setPeers()
	want("exit node gone from the network map", false)
	if err := g.CheckDial(peerIP); err != tsdial.ErrExitGuardTailnet {
		t.Errorf("the address of a peer that is gone: %v", err)
	}

	b.mu.Lock()
	b.resetForProfileChangeLocked()
	b.mu.Unlock()
	want("after a profile reset, the exit node still in the prefs", false)

	edit("")
	if g.Enforcing() {
		t.Error("still enforced after the exit node was cleared")
	}
	want("no exit node", true)
}

// The app's exit node, cleared meanwhile: the edit changes nothing in the
// prefs and still releases the guard.
func TestExitGuardReleasedByAnEditThatChangesNothing(t *testing.T) {
	b := newTestLocalBackend(t)
	g := &tsdial.ExitGuard{}
	g.ExpectExitNode()
	b.dialer.ExitGuard = g

	if _, err := b.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{Hostname: "x"}, HostnameSet: true}); err != nil {
		t.Fatal(err)
	}
	if !g.Enforcing() {
		t.Fatal("released by an edit that does not touch the exit node")
	}
	for range 2 {
		if _, err := b.EditPrefs(&ipn.MaskedPrefs{ExitNodeIDSet: true, ExitNodeIPSet: true}); err != nil {
			t.Fatal(err)
		}
	}
	if g.Enforcing() {
		t.Error("not released")
	}
}

func TestPrefsSelectExitNode(t *testing.T) {
	for _, tt := range []struct {
		prefs ipn.Prefs
		want  bool
	}{
		{ipn.Prefs{}, false},
		{ipn.Prefs{ExitNodeID: "x"}, true},
		{ipn.Prefs{ExitNodeIP: netip.MustParseAddr("100.64.0.2")}, true},
		{ipn.Prefs{AutoExitNode: ipn.AnyExitNode}, true},
	} {
		if got := prefsSelectExitNode(tt.prefs.View()); got != tt.want {
			t.Errorf("%v: %v, want %v", tt.prefs.Pretty(), got, tt.want)
		}
	}
	if prefsSelectExitNode(ipn.PrefsView{}) {
		t.Error("invalid prefs select an exit node")
	}
}

func TestPublicDNSName(t *testing.T) {
	b := newTestLocalBackend(t)
	if b.PublicDNSName("example.com") {
		t.Error("a name counts as public without a network map")
	}
	self := &tailcfg.Node{ID: 1, Name: "phone.corp-net.example.", Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}
	b.currentNode().SetNetMap(&netmap.NetworkMap{
		SelfNode: self.View(),
		DNS: tailcfg.DNSConfig{
			Domains: []string{"search.example."},
			Routes: map[string][]*dnstype.Resolver{
				"Split.Example.": {{Addr: "10.0.0.1"}},
				"empty.example":  nil,
				".":              {{Addr: "10.0.0.2"}},
			},
		},
	})
	for name, want := range map[string]bool{
		"example.com":               true,
		"EXAMPLE.COM.":              true,
		"notsplit.example":          true,
		"mysplit.example":           true,
		"ts.net.example.com":        true,
		"":                          false,
		"printer":                   false,
		"peer.corp-net.example":     false,
		"corp-net.example.":         false,
		"host.other-tailnet.ts.net": false,
		"db.split.example":          false,
		"SPLIT.EXAMPLE.":            false,
		"a.empty.example":           false,
		"wiki.search.example":       false,
		"nas.local":                 false,
		"router.lan":                false,
		"nas.home.arpa":             false,
		"1.0.64.100.in-addr.arpa":   false,
		"1.1.168.192.in-addr.arpa.": false,
		"service.internal":          false,
	} {
		if got := b.PublicDNSName(name); got != want {
			t.Errorf("PublicDNSName(%q) = %v, want %v", name, got, want)
		}
	}
}
