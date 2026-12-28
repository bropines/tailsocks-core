// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
)

var errTunnelTest = errors.New("stopped before it connects")

// fakeTunnel is a tunnelSystem. Nothing in these tests connects: every socket
// is stopped by its Control function.
type fakeTunnel struct {
	iface    tunnelIface
	err      error
	ownAddrs []netip.Addr
	ownErr   error
	bindErr  error
	binds    []string       // "v4 to 7"
	changeTo *tunnelIface   // what the interface is after bind
	did      func(s string) // or nil
}

func (f *fakeTunnel) tunnel(string) (tunnelIface, error) { return f.iface, f.err }
func (f *fakeTunnel) own() ([]netip.Addr, error)         { return f.ownAddrs, f.ownErr }
func (f *fakeTunnel) bind(_ syscall.RawConn, v6 bool, index int) error {
	family := "v4"
	if v6 {
		family = "v6"
	}
	if index != f.iface.index {
		family = "WRONG NUMBER " + family
	}
	f.binds = append(f.binds, family)
	if f.did != nil {
		f.did("tunnel " + family)
	}
	if f.changeTo != nil {
		f.iface = *f.changeTo
	}
	return f.bindErr
}

func ips(list ...string) (out []netip.Addr) {
	for _, s := range list {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func prefixes(list ...string) (out []netip.Prefix) {
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func newTunnelDialer(g *ExitGuard, f *fakeTunnel, did func(string)) *Dialer {
	f.did, f.bindErr = did, errTunnelTest
	d := &Dialer{ExitGuard: g, tunnelSys: f, tunName: "utun842"}
	d.peerDialerOnce.Do(func() {
		d.peerDialer = &net.Dialer{Control: func(string, string, syscall.RawConn) error {
			did("plain")
			return errTunnelTest
		}}
	})
	return d
}

func TestTunnelOnly(t *testing.T) {
	all := []string{"0.0.0.0/0", "::/0", "100.64.0.0/10", "fd7a:115c:a1e0::/48"}
	home := []string{"192.168.7.0/24"}
	both := []string{"100.64.0.5", "fd7a:115c:a1e0::5"}
	for _, tt := range []struct {
		name          string
		off           bool // TunnelOnly is not set
		netstack      bool // userspace networking
		noExitNode    bool
		allowLAN      bool
		routes, local []string // nil is a router that was never configured
		tailnet       bool     // the address is a device's or behind a subnet router
		own           []string
		ifaceErr      error
		addrs         []string // the tunnel's
		peerAPI       bool
		network       string // default tcp
		dial          string
		want          string // what was done, or "refused"
	}{
		{name: "the_internet", routes: all, addrs: both, dial: "192.0.2.1:443", want: "tunnel v4"},
		{name: "the_internet_over_IPv6", routes: all, addrs: both, dial: "[2001:db8::1]:443", want: "tunnel v6"},
		{name: "IPv4_inside_IPv6", routes: all, addrs: both, dial: "[::ffff:192.0.2.1]:443", want: "tunnel v4"},
		{name: "DNS_over_UDP", routes: all, addrs: both, network: "udp4", dial: "192.0.2.1:53", want: "tunnel v4"},
		{name: "MagicDNS", routes: all, addrs: both, network: "udp4", dial: "100.100.100.100:53", want: "tunnel v4"},
		{name: "a_device", routes: all, addrs: both, tailnet: true, dial: "100.64.0.9:80", want: "tunnel v4"},
		{name: "the_LAN_without_LAN_access", routes: all, addrs: both, dial: "192.168.7.1:443", want: "tunnel v4"},
		{name: "the_peerAPI", routes: all, addrs: both, peerAPI: true, dial: "100.64.0.9:80", want: "tunnel v4"},
		{name: "the_peerAPI_without_any_route", addrs: both, peerAPI: true, dial: "[fd7a:115c:a1e0::9]:80", want: "tunnel v6"},

		// No way out when something is missing.
		{name: "no_interface", routes: all, ifaceErr: errors.New("gone"), dial: "192.0.2.1:443", want: "refused"},
		{name: "no_address", routes: all, dial: "192.0.2.1:443", want: "refused"},
		{name: "an_IPv4_only_tunnel", routes: all, addrs: both[:1], dial: "[2001:db8::1]:443", want: "refused"},
		{name: "an_IPv6_only_tunnel", routes: all, addrs: both[1:], dial: "192.0.2.1:443", want: "refused"},
		{name: "only_a_link_local_address", routes: all, addrs: []string{"fe80::1"}, dial: "[2001:db8::1]:443", want: "refused"},
		{name: "the_peerAPI_without_an_interface", routes: all, ifaceErr: errors.New("gone"), peerAPI: true, dial: "100.64.0.9:80", want: "refused"},
		{name: "the_system_has_no_routes_yet", addrs: both, dial: "192.0.2.1:443", want: "refused"},
		{name: "not_this_route_yet", routes: all[2:], addrs: both, dial: "192.0.2.1:443", want: "refused"},
		{name: "not_this_device_s_route_yet", routes: all[3:], addrs: both, tailnet: true, dial: "100.64.0.9:80", want: "refused"},
		{name: "a_subnet_that_looks_like_the_LAN_without_its_route", routes: all[2:], addrs: both, allowLAN: true, tailnet: true, dial: "192.168.9.1:80", want: "refused"},

		// CONTROL: what is not in the tunnel works as before.
		{name: "loopback", routes: all, addrs: both, ifaceErr: errors.New("gone"), dial: "127.0.0.1:80", want: "plain"},
		{name: "IPv6_loopback", routes: all, addrs: both, ifaceErr: errors.New("gone"), dial: "[::1]:80", want: "plain"},
		{name: "this_node", routes: all, addrs: both, own: both, dial: "100.64.0.5:80", want: "plain"},
		{name: "this_node_s_peerAPI", routes: all, addrs: both, own: both, peerAPI: true, dial: "100.64.0.5:80", want: "plain"},
		{name: "this_computer_s_LAN_address", routes: all, addrs: both, own: []string{"192.168.7.2"}, dial: "192.168.7.2:80", want: "plain"},
		{name: "the_allowed_LAN", allowLAN: true, routes: all, local: home, addrs: both, dial: "192.168.7.1:443", want: "system"},
		{name: "a_network_of_virtual_machines", routes: all, local: home, addrs: both, dial: "192.168.7.1:443", want: "system"},
		{name: "the_allowed_LAN_before_the_routes", allowLAN: true, routes: all[2:], addrs: both, dial: "192.168.7.1:443", want: "system"},

		// CONTROL: the leak without this file, and where it does not apply.
		{name: "off", off: true, routes: all, addrs: both, dial: "192.0.2.1:443", want: "plain"},
		{name: "off_the_route_is_not_there_yet", off: true, routes: all[2:], addrs: both, dial: "192.0.2.1:443", want: "system"},
		{name: "off_the_peerAPI", off: true, routes: all, addrs: both, peerAPI: true, dial: "100.64.0.9:80", want: "plain"},
		{name: "no_exit_node", noExitNode: true, routes: all[2:], ifaceErr: errors.New("gone"), dial: "100.64.0.9:80", want: "plain"},
		{name: "no_exit_node_the_peerAPI", noExitNode: true, routes: all[2:], ifaceErr: errors.New("gone"), peerAPI: true, dial: "100.64.0.9:80", want: "plain"},
		{name: "userspace_networking", netstack: true, addrs: both, dial: "192.0.2.1:443", want: "netstack"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var done []string
			did := func(s string) { done = append(done, s) }
			// The controls also need BeforeRoutes: without it, what is meant
			// for the tunnel is refused before its route is there (patch 93).
			// With the protection on, that option must change nothing.
			g := &ExitGuard{TunnelOnly: !tt.off, BeforeRoutes: true}
			g.SetPrefs(!tt.noExitNode, tt.allowLAN)
			g.SetRoutes(func(netip.Addr) bool { return true }, func() bool { return true })
			g.SetTailnet(func(netip.Addr) (bool, bool) { return tt.tailnet, true })
			f := &fakeTunnel{iface: tunnelIface{7, ips(tt.addrs...)}, err: tt.ifaceErr, ownAddrs: ips(tt.own...)}
			d := newTunnelDialer(g, f, did)
			d.SetSystemDialerForTest(func(context.Context, string, string) (net.Conn, error) {
				did("system")
				return nil, errTunnelTest
			})
			if tt.netstack {
				d.UseNetstackForIP = func(netip.Addr) bool { return true }
				netstack := func(context.Context, netip.AddrPort) (net.Conn, error) {
					did("netstack")
					return nil, errTunnelTest
				}
				d.NetstackDialTCP, d.NetstackDialUDP = netstack, netstack
			}
			d.SetRoutes(prefixes(tt.routes...), prefixes(tt.local...))

			var c net.Conn
			var err error
			network := tt.network
			if network == "" {
				network = "tcp"
			}
			if tt.peerAPI {
				c, err = d.dialPeerAPI(t.Context(), network, tt.dial)
			} else {
				c, err = d.dialOneUser(t.Context(), network, netip.MustParseAddrPort(tt.dial))
			}
			if c != nil || err == nil {
				t.Fatalf("connection %v, error %v; want only the error", c, err)
			}
			got := strings.Join(done, ", ")
			if tt.want == "refused" {
				if got != "" || !errors.Is(err, ErrTunnelOnly) && !errors.Is(err, ErrExitGuard) {
					t.Errorf("did %q, error %v; want nothing done and a refusal", got, err)
				}
				return
			}
			if got != tt.want || !errors.Is(err, errTunnelTest) {
				t.Errorf("did %q, error %v; want %q", got, err, tt.want)
			}
		})
	}
}

// What the block recognizes the socket by, and the number's last check.
func TestTunnelDialer(t *testing.T) {
	iface := tunnelIface{7, ips("fe80::1", "10.1.1.1", "100.64.0.5", "fd7a:115c:a1e0::5")}
	for _, tt := range []struct{ network, to, src string }{
		{"tcp", "192.0.2.1", "100.64.0.5:0"},
		{"tcp6", "2001:db8::1", "[fd7a:115c:a1e0::5]:0"},
		{"udp4", "192.0.2.1", "100.64.0.5:0"},
		{"udp6", "2001:db8::1", "[fd7a:115c:a1e0::5]:0"},
	} {
		f := &fakeTunnel{iface: iface}
		d := &Dialer{ExitGuard: &ExitGuard{TunnelOnly: true}, tunnelSys: f}
		nd, err := d.tunnelDialer(tt.network, netip.MustParseAddr(tt.to))
		if err != nil {
			t.Fatal(err)
		}
		if nd.LocalAddr == nil || nd.LocalAddr.String() != tt.src || nd.LocalAddr.Network() != tt.network[:3] {
			t.Errorf("%s to %s: from %v, want %s", tt.network, tt.to, nd.LocalAddr, tt.src)
		}
		if d.getPeerDialer().LocalAddr != nil || d.getPeerDialer().Control != nil {
			t.Fatal("the dialer that others use was changed")
		}
		if err := nd.Control("", "", nil); err != nil {
			t.Errorf("CONTROL, nothing changed: %v", err)
		}
		for name, now := range map[string]tunnelIface{
			"another number":               {8, iface.addrs},
			"the address is not there":     {7, iface.addrs[:1]},
			"another one with that number": {7, ips("192.168.1.5")},
		} {
			f.iface, f.changeTo = iface, &now
			if err := nd.Control("", "", nil); !errors.Is(err, ErrTunnelOnly) {
				t.Errorf("%s: error %v, want a refusal", name, err)
			}
		}
		f.iface, f.changeTo, f.bindErr = iface, nil, errTunnelTest
		if err := nd.Control("", "", nil); !errors.Is(err, errTunnelTest) || !errors.Is(err, ErrTunnelOnly) {
			t.Errorf("the socket cannot be bound: error %v", err)
		}
	}
	for _, sys := range []tunnelSystem{&fakeTunnel{err: errTunnelTest}, &fakeTunnel{iface: iface}} {
		var told error
		calls := 0
		d := &Dialer{tunnelSys: sys, ExitGuard: &ExitGuard{TunnelOnly: true, OnTunnel: func(err error) { told = err; calls++ }}}
		_, err := d.tunnelDialer("tcp", netip.MustParseAddr("192.0.2.1"))
		if calls != 1 || (told == nil) != (err == nil) {
			t.Errorf("error %v, told %v in %d calls", err, told, calls)
		}
	}
}

// This computer's addresses are not known: not a direct dial to one of them.
func TestTunnelOnlyOwnUnknown(t *testing.T) {
	var done []string
	g := &ExitGuard{TunnelOnly: true}
	g.SetPrefs(true, false)
	g.SetRoutes(func(netip.Addr) bool { return true }, func() bool { return true })
	d := newTunnelDialer(g, &fakeTunnel{ownErr: errTunnelTest}, func(s string) { done = append(done, s) })
	d.SetRoutes(prefixes("0.0.0.0/0"), nil)
	_, err := d.dialOneUser(t.Context(), "tcp", netip.MustParseAddrPort("192.0.2.1:443"))
	if !errors.Is(err, ErrTunnelOnly) || !errors.Is(err, errTunnelTest) || len(done) > 0 {
		t.Errorf("did %q, error %v", done, err)
	}
}

// A connection into the tunnel from before an exit node was selected has no
// binding, so it ends when one is. It is kept while none is.
func TestTunnelOnlyEndsEarlierConnections(t *testing.T) {
	g := &ExitGuard{TunnelOnly: true}
	g.SetPrefs(false, false)
	g.SetRoutes(func(netip.Addr) bool { return true }, func() bool { return true })
	d := &Dialer{ExitGuard: g, tunnelSys: &fakeTunnel{ownAddrs: ips("100.64.0.5")}}
	dial := func(to string, selected bool) (net.Conn, net.Conn, error) {
		near, far := tcpPair(t)
		c, err := d.dialForTunnel(t.Context(), "tcp", netip.MustParseAddrPort(to), func() (net.Conn, error) {
			if selected {
				g.SetPrefs(true, false) // while it is being opened
			}
			return near, nil
		}, func() (net.Conn, error) {
			return nil, errTunnelTest
		})
		return c, far, err
	}
	_, peer, err := dial("100.64.0.9:80", false)
	if err != nil {
		t.Fatal(err)
	}
	_, own, err := dial("100.64.0.5:80", false)
	if err != nil {
		t.Fatal(err)
	}
	g.SetPrefs(false, true)
	if ended, _ := closed(peer); ended {
		t.Error("CONTROL: closed though no exit node is selected")
	}
	g.SetPrefs(true, false)
	if ended, _ := closed(peer); !ended {
		t.Error("the connection goes on without a binding")
	}
	if ended, _ := closed(own); ended {
		t.Error("a connection to this computer was closed")
	}
	if n := g.numTracked(); n != 0 {
		t.Errorf("%d connections are still tracked", n)
	}

	g.SetPrefs(false, false)
	c, far, err := dial("100.64.0.9:80", true)
	if ended, _ := closed(far); c != nil || !errors.Is(err, ErrTunnelOnly) || !ended {
		t.Errorf("selected while it was being opened: %v, %v, closed: %v", c, err, ended)
	}
}
