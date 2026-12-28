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

// TestExitGuardBeforeTheSystemsRoutes: with a kernel TUN the network map says
// that the exit node carries an address, and the system does not have that
// route yet. Nobody may dial directly then. The DNS forwarder's connections to
// public resolvers over HTTPS end up here. Nothing here leaves the computer:
// the system's dialer is a stand-in, and the others stop before they connect.
// (TailSocks)
func TestExitGuardBeforeTheSystemsRoutes(t *testing.T) {
	const (
		public = "192.0.2.1:443" // TEST-NET-1
		mapped = "[::ffff:192.0.2.1]:443"
		lan    = "192.168.7.1:443"
		peer   = "100.64.0.1:443"
	)
	all := []string{"0.0.0.0/0", "100.64.0.0/10"}
	tailnet := []string{"100.64.0.0/10"}
	home := []string{"192.168.7.0/24"}
	for _, tt := range []struct {
		name          string
		exitNode      bool
		allowLAN      bool
		option        bool     // BeforeRoutes
		routes, local []string // nil is a router that was never configured
		dial          string
		want          string // "system", "peer" or "refused"
	}{
		{"no routes at all", true, false, false, nil, nil, public, "refused"},
		{"only the tailnet's routes", true, false, false, tailnet, nil, public, "refused"},
		{"the local network stays open, but not the internet", true, true, false, tailnet, home, public, "refused"},
		{"a peer before its route", true, false, false, nil, nil, peer, "refused"},
		// CONTROL: what must still work.
		{"the route is there", true, false, false, all, nil, public, "peer"},
		{"an IPv4 address inside an IPv6 one", true, false, false, all, nil, mapped, "peer"},
		{"a peer whose route is there", true, false, false, all, nil, peer, "peer"},
		{"the local network that is allowed", true, true, false, all, home, lan, "system"},
		{"no exit node", false, false, false, tailnet, nil, public, "system"},
		// The option brings the leak back, and changes nothing else.
		{"with the option, before the route", true, false, true, tailnet, nil, public, "system"},
		{"with the option, the route is there", true, false, true, all, nil, public, "peer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := &ExitGuard{BeforeRoutes: tt.option}
			g.SetPrefs(tt.exitNode, tt.allowLAN)
			g.SetRoutes(func(netip.Addr) bool { return true }, up(true))

			var dialed []string
			d := &Dialer{ExitGuard: g} // without UseNetstackForIP: a kernel TUN
			systemDial := func(context.Context, string, string) (net.Conn, error) {
				dialed = append(dialed, "system")
				c, other := net.Pipe()
				t.Cleanup(func() { c.Close(); other.Close() })
				return c, nil
			}
			d.SetSystemDialerForTest(systemDial)
			errStop := errors.New("not connected in a test")
			d.peerDialerOnce.Do(func() {
				d.peerDialer = &net.Dialer{Control: func(string, string, syscall.RawConn) error {
					dialed = append(dialed, "peer")
					return errStop
				}}
			})
			d.SetRoutes(prefixes(tt.routes...), prefixes(tt.local...))

			ctx := t.Context()
			if tt.routes == nil {
				// Without the fix net.Dialer would really connect here. With
				// a context that is already over it does not.
				ended, cancel := context.WithCancel(ctx)
				cancel()
				ctx = ended
			}
			c, err := d.dialOneUser(ctx, "tcp", netip.MustParseAddrPort(tt.dial))
			if c != nil {
				c.Close()
			}
			got := strings.Join(dialed, ", ")
			if tt.want == "refused" {
				if got != "" || !errors.Is(err, ErrExitGuard) && !errors.Is(err, ErrExitGuardTailnet) {
					t.Errorf("dialed %q, error %v; want nothing dialed and a refusal", got, err)
				}
				return
			}
			if got != tt.want {
				t.Errorf("dialed %q, error %v; want %q", got, err, tt.want)
			}
		})
	}
}

// TestBeforeRoutesKeepsTunnelOnly: the option turns nothing of tunnel_only.go
// off. Without a route there is still no connection at all.
func TestBeforeRoutesKeepsTunnelOnly(t *testing.T) {
	for _, option := range []bool{false, true} {
		g := &ExitGuard{TunnelOnly: true, BeforeRoutes: option}
		g.SetPrefs(true, false)
		g.SetRoutes(func(netip.Addr) bool { return true }, up(true))
		var dialed []string
		did := func(s string) { dialed = append(dialed, s) }
		f := &fakeTunnel{iface: tunnelIface{index: 7, addrs: ips("100.64.0.5")}, ownAddrs: ips("100.64.0.5")}
		d := newTunnelDialer(g, f, did)
		d.SetSystemDialerForTest(func(context.Context, string, string) (net.Conn, error) {
			did("system")
			return nil, errTunnelTest
		})
		d.SetRoutes(prefixes("100.64.0.0/10"), nil) // not the exit node's
		if _, err := d.dialOneUser(t.Context(), "tcp4", netip.MustParseAddrPort("192.0.2.1:443")); !errors.Is(err, ErrTunnelOnly) || len(dialed) != 0 {
			t.Errorf("option %v: dialed %q, error %v; want nothing dialed and ErrTunnelOnly", option, dialed, err)
		}
	}
}

// TestBeforeRoutesNeedsTheKillSwitch: without it, and with userspace
// networking, dials are upstream's whatever the option is.
func TestBeforeRoutesNeedsTheKillSwitch(t *testing.T) {
	for _, tt := range []struct {
		name      string
		guard     *ExitGuard
		userspace bool
		want      string
	}{
		{"no kill switch", nil, false, "system"},
		{"userspace networking", &ExitGuard{}, true, "netstack"},
		{"userspace networking with the option", &ExitGuard{BeforeRoutes: true}, true, "netstack"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.guard.SetPrefs(true, false)
			tt.guard.SetRoutes(func(netip.Addr) bool { return true }, up(true))
			got := ""
			d := &Dialer{ExitGuard: tt.guard}
			d.SetSystemDialerForTest(func(context.Context, string, string) (net.Conn, error) {
				got += "system"
				return nil, errTunnelTest
			})
			if tt.userspace {
				dial := func(context.Context, netip.AddrPort) (net.Conn, error) {
					got += "netstack"
					return nil, errTunnelTest
				}
				d.UseNetstackForIP = func(netip.Addr) bool { return true }
				d.NetstackDialTCP, d.NetstackDialUDP = dial, dial
			}
			d.SetRoutes(prefixes("100.64.0.0/10"), nil)
			if _, err := d.dialOneUser(t.Context(), "tcp4", netip.MustParseAddrPort("192.0.2.1:443")); !errors.Is(err, errTunnelTest) || got != tt.want {
				t.Errorf("dialed %q, error %v; want %q", got, err, tt.want)
			}
		})
	}
}
