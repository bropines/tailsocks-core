// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	allowedCGNAT = "100.90.0.9"  // in another VPN's network
	tailnetPeer  = "100.90.0.1"  // a tailnet device with an address in it
	allowedLAN   = "192.168.7.9" // in an allowed local network
	subnetHost   = "192.168.7.1" // behind a tailnet subnet router
	allowedV6    = "fd12:3456::9"
)

// allowGuard allows three networks. Two addresses in them are the tailnet's.
func allowGuard() *ExitGuard {
	g := &ExitGuard{Allow: []netip.Prefix{
		netip.MustParsePrefix("100.90.0.0/16"),
		netip.MustParsePrefix("192.168.7.0/24"),
		netip.MustParsePrefix("fd12:3456::/32"),
	}}
	g.SetTailnet(func(ip netip.Addr) (in, known bool) {
		return ip.String() == tailnetPeer || ip.String() == subnetHost, true
	})
	return g
}

// recorder is a Dialer that says which way each dial took, and lets none out.
func recorder(g *ExitGuard, routed func(netip.Addr) bool) (d *Dialer, way func(ctx context.Context, network, addr string) string) {
	errNetstack, errDirect := errors.New("netstack"), errors.New("direct")
	viaNetstack := func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errNetstack }
	d = &Dialer{UseNetstackForIP: routed, NetstackDialTCP: viaNetstack, NetstackDialUDP: viaNetstack, ExitGuard: g}
	d.SetRoutes([]netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")}, nil) // so that SystemDial is used
	d.SetSystemDialerForTest(func(context.Context, string, string) (net.Conn, error) { return nil, errDirect })
	return d, func(ctx context.Context, network, addr string) string {
		_, err := d.dialOneUser(ctx, network, netip.MustParseAddrPort(addr))
		for _, known := range []error{errNetstack, errDirect} {
			if errors.Is(err, known) {
				return known.Error()
			}
		}
		if errors.Is(err, ErrExitGuard) || errors.Is(err, ErrExitGuardTailnet) || errors.Is(err, ErrExitGuardNoMap) {
			return "refused"
		}
		return "unexpected: " + err.Error()
	}
}

func TestExitAllow(t *testing.T) {
	all := func(netip.Addr) bool { return true }
	onlyTailnet := routedOnly(tailnetPeer, subnetHost)
	for _, tt := range []struct {
		name     string
		selected bool
		routed   func(netip.Addr) bool
		want     map[string]string
	}{
		{"no exit node", false, onlyTailnet, map[string]string{
			allowedCGNAT: "direct", allowedLAN: "direct", allowedV6: "direct", "192.0.2.1": "direct", "192.168.8.1": "direct",
			tailnetPeer: "netstack", subnetHost: "netstack",
			"100.91.0.1": "refused", "fd7a:115c:a1e0::9": "refused",
		}},
		{"exit node up", true, all, map[string]string{
			allowedCGNAT: "direct", allowedLAN: "direct", allowedV6: "direct",
			tailnetPeer: "netstack", subnetHost: "netstack",
			"100.91.0.1": "netstack", "192.0.2.1": "netstack", "192.168.8.1": "netstack",
		}},
		{"exit node lost", true, onlyTailnet, map[string]string{
			allowedCGNAT: "direct", allowedLAN: "direct", allowedV6: "direct", "::ffff:" + allowedLAN: "direct",
			tailnetPeer: "netstack", subnetHost: "netstack",
			"100.91.0.1": "refused", "192.0.2.1": "refused", "192.168.8.1": "refused", "::ffff:" + subnetHost: "refused",
		}},
		// Expired devices, for example: theirs, but without a route.
		{"exit node and peers lost", true, routedOnly(), map[string]string{
			allowedCGNAT: "direct", allowedLAN: "direct",
			tailnetPeer: "refused", subnetHost: "refused", "192.0.2.1": "refused",
		}},
		{"peers lost, no exit node", false, routedOnly(), map[string]string{
			allowedCGNAT: "direct", tailnetPeer: "refused",
		}},
	} {
		for _, network := range []string{"tcp", "udp"} {
			g := allowGuard()
			g.SetRoutes(tt.routed, up(tt.routed(netip.MustParseAddr("192.0.2.1"))))
			g.SetPrefs(tt.selected, false)
			d, way := recorder(g, tt.routed)
			for ip, want := range tt.want {
				addr := netip.AddrPortFrom(netip.MustParseAddr(ip), 80).String()
				if got := way(context.Background(), network, addr); got != want {
					t.Errorf("%s: %s %s: %s, want %s", tt.name, network, ip, got, want)
				}
				if want == "direct" || want == "netstack" {
					_, via, err := d.UserDialPlan(context.Background(), network, addr)
					if err != nil || via != (want == "netstack") {
						t.Errorf("%s: the plan for %s: via Tailscale %v, %v", tt.name, ip, via, err)
					}
				}
			}
			if !tt.selected {
				continue
			}
			// With WithoutAllow, as if the list were empty.
			want := "refused"
			if tt.name == "exit node up" {
				want = "netstack"
			}
			if got := way(WithoutAllow(context.Background()), network, allowedCGNAT+":80"); got != want {
				t.Errorf("%s: without the list: %s, want %s", tt.name, got, want)
			}
		}
	}
}

// As long as the tailnet's addresses are not known, the list permits nothing,
// and what needs no permission stays as it is.
func TestExitAllowWithoutNetworkMap(t *testing.T) {
	for name, forget := range map[string]func(*ExitGuard){
		"never set": func(g *ExitGuard) { g.tailnet.Store(nil) },
		"no map":    func(g *ExitGuard) { g.SetTailnet(func(netip.Addr) (bool, bool) { return false, false }) },
	} {
		g := allowGuard()
		forget(g)
		blocked := 0
		g.OnBlock = func() { blocked++ }
		check := func(ip string, want error) {
			t.Helper()
			if err := g.CheckDial(netip.MustParseAddr(ip)); err != want {
				t.Errorf("%s: %s: %v, want %v", name, ip, err, want)
			}
		}
		check(allowedLAN, ErrExitGuardNoMap) // before the prefs
		g.SetPrefs(true, false)
		check(allowedCGNAT, ErrExitGuardNoMap)
		check(allowedLAN, ErrExitGuardNoMap)
		check("192.0.2.1", ErrExitGuard)
		if blocked != 4 {
			t.Errorf("%s: %d refusals reported, want 4", name, blocked)
		}
		// What the exit node can carry, it still does.
		_, way := recorder(g, func(netip.Addr) bool { return true })
		if got := way(context.Background(), "tcp", allowedLAN+":80"); got != "netstack" {
			t.Errorf("%s: with an exit node: %s, want netstack", name, got)
		}
		g.SetPrefs(false, false)
		check(allowedCGNAT, ErrExitGuardNoMap)
		check(allowedLAN, nil)
		if blocked != 4 {
			t.Errorf("%s: reported without an exit node", name)
		}
	}
}

// An address of a link-local network needs a zone, which no prefix contains.
func TestExitAllowZone(t *testing.T) {
	g := &ExitGuard{Allow: []netip.Prefix{netip.MustParsePrefix("fe80::/64")}}
	g.SetTailnet(func(netip.Addr) (bool, bool) { return false, true })
	g.SetPrefs(true, false)
	if err := g.CheckDial(netip.MustParseAddr("fe80::1%en0")); err != nil {
		t.Error(err)
	}
}

// What the list let through stays when an exit node is selected, and is closed
// when its address turns out to be the tailnet's, or may be.
func TestExitAllowClosesWhatBecomesTheTailnets(t *testing.T) {
	for name, after := range map[string][2]bool{"a peer's": {true, true}, "unknown": {false, false}} {
		g := allowGuard()
		g.SetPrefs(false, false)
		near, far := tcpPair(t)
		if _, err := g.Track(near, netip.MustParseAddr(allowedCGNAT)); err != nil {
			t.Fatal(err)
		}
		g.SetPrefs(true, false)
		g.TailnetChanged()
		if got, _ := closed(far); got {
			t.Fatal("closed although it is allowed")
		}
		g.SetTailnet(func(netip.Addr) (bool, bool) { return after[0], after[1] })
		g.TailnetChanged()
		if got, _ := closed(far); !got {
			t.Errorf("%s: still open", name)
		}
	}

	// It became a peer's while it was being dialed.
	g := allowGuard()
	g.SetPrefs(true, false)
	near, far := tcpPair(t)
	if _, err := g.Track(near, netip.MustParseAddr(tailnetPeer)); err == nil {
		t.Error("a peer's address is open directly")
	}
	if got, _ := closed(far); !got {
		t.Error("it was not closed")
	}

	// A connection that the list does not cover is closed by the selection.
	g = allowGuard()
	g.SetPrefs(false, false)
	near, far = tcpPair(t)
	if _, err := g.trackCtx(WithoutAllow(context.Background()), near, netip.MustParseAddr(allowedLAN)); err != nil {
		t.Fatal(err)
	}
	g.SetPrefs(true, false)
	if got, _ := closed(far); !got {
		t.Error("WithoutAllow: still open with an exit node")
	}
}

// The peerAPI is for peers only: not for a stranger with the address of one
// that is gone, such as the exit node that was asked for DNS.
func TestExitAllowIsNotForPeerAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, selected := range []bool{false, true} {
		g := allowGuard()
		g.SetRoutes(routedOnly(), up(false))
		g.SetPrefs(selected, false)
		d, _ := recorder(g, routedOnly())
		if _, err := d.dialPeerAPI(ctx, "tcp", allowedCGNAT+":1"); !errors.Is(err, ErrExitGuardTailnet) {
			t.Errorf("exit node %v: %v, want ErrExitGuardTailnet", selected, err)
		}
	}
}

// A DNS server in an allowed network is asked directly, with and without the
// exit node's route, but only for public names. The others are not.
func TestExitAllowNames(t *testing.T) {
	const name = "name.example"
	for _, tt := range []struct {
		desc    string
		server  string
		public  bool
		routeUp bool
		doh     bool // the exit node serves DNS
		want    string
	}{
		{"exit node up", allowedLAN, true, true, false, "direct"},
		{"exit node lost", allowedLAN, true, false, false, "direct"},
		{"exit node lost, its DNS still set", allowedLAN, true, false, true, "direct"},
		{"not a public name", allowedLAN, false, true, false, "netstack"},
		{"not a public name, exit node lost", allowedLAN, false, false, false, ""},
		{"a tailnet address", subnetHost, true, true, false, "netstack"},
		{"a tailnet address, exit node lost", subnetHost, true, false, false, ""},
		{"not in the list", "192.0.2.53", true, true, false, "netstack"},
		{"not in the list, exit node lost", "192.0.2.53", true, false, false, ""},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var mu sync.Mutex
			var ways []string
			answer := func(way string) (net.Conn, error) {
				mu.Lock()
				defer mu.Unlock()
				ways = append(ways, way)
				client, srv := net.Pipe()
				go answerDNSWith(t, srv, dnsmessage.RCodeSuccess)
				return client, nil
			}
			g := allowGuard()
			g.Resolvers = []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr(tt.server), 53)}
			// The default route leads to each address, or to none.
			routed := func(netip.Addr) bool { return tt.routeUp }
			g.SetRoutes(routed, up(tt.routeUp))
			g.SetPublicName(func(n string) bool { return tt.public && n == name })
			g.SetPrefs(true, false)
			d, _ := recorder(g, routed)
			d.NetstackDialTCP = func(context.Context, netip.AddrPort) (net.Conn, error) { return answer("netstack") }
			d.NetstackDialUDP = d.NetstackDialTCP
			d.SetSystemDialerForTest(func(_ context.Context, _, addr string) (net.Conn, error) {
				if !strings.HasPrefix(addr, tt.server+":") {
					t.Errorf("dialed %s", addr)
				}
				return answer("direct")
			})
			if tt.doh {
				d.SetExitDNSDoH("http://100.64.0.5:1/dns-query")
			}
			_, err := d.userDialResolveAll(ctx, "tcp4", name+":80")
			mu.Lock()
			defer mu.Unlock()
			if tt.want == "" {
				if !errors.Is(err, ErrExitGuard) || len(ways) > 0 {
					t.Errorf("err %v, asked %v; want a refusal and no question", err, ways)
				}
			} else if err != nil || len(ways) == 0 || slices.ContainsFunc(ways, func(w string) bool { return w != tt.want }) {
				t.Errorf("err %v, asked %v; want only %s", err, ways, tt.want)
			}
		})
	}
}

// Without the exit node's route, only the servers in the list are asked.
func TestExitAllowAsksNoOtherServer(t *testing.T) {
	g := allowGuard()
	g.Resolvers = []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.53:53"),
		netip.MustParseAddrPort(allowedLAN + ":53"),
		netip.MustParseAddrPort(subnetHost + ":53"),
	}
	g.SetPublicName(func(string) bool { return true })
	if got := g.allowedResolvers("name.example"); !slices.Equal(got, g.Resolvers[1:2]) {
		t.Errorf("got %v", got)
	}
}

// A name follows the address it resolves to.
func TestExitAllowNamesFollowTheirAddress(t *testing.T) {
	for ip, want := range map[string]string{allowedCGNAT: "direct", tailnetPeer: "netstack", "192.0.2.1": "netstack"} {
		g := allowGuard()
		all := func(netip.Addr) bool { return true }
		g.SetRoutes(all, up(true))
		g.SetPrefs(true, false)
		d, _ := recorder(g, all)
		d.SetResolveMagicDNS(func(string, string) (netip.Addr, bool) { return netip.MustParseAddr(ip), true })
		if _, err := d.UserDial(context.Background(), "tcp", "name.example:80"); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %s", ip, err, want)
		}
	}
}
