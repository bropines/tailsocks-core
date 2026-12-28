// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package resolver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/tsdial"
	"tailscale.com/types/dnstype"
	"tailscale.com/util/dnsname"
)

// A server in an allowed network is asked directly over UDP and TCP, also
// without the exit node's route. Not over HTTPS, not if its address is the
// tailnet's, and for a name that may be the tailnet's only by a split-DNS
// route. The rescue follows the same rule.
func TestExitAllowUpstreams(t *testing.T) {
	const name = "name.example."
	for _, tt := range []struct {
		desc       string
		upstream   string
		suffix     dnsname.FQDN
		public     bool
		rescue     bool // the server is only a fallback
		wantDirect bool
	}{
		{"public name", "192.168.7.9:53", ".", true, false, true},
		{"name that may be the tailnet's", "192.168.7.9:53", ".", false, false, false},
		{"split DNS", "192.168.7.9:53", "example.", false, false, true},
		{"tailnet address", "192.168.7.1:53", ".", true, false, false},
		{"not in the list", "192.0.2.53:53", ".", true, false, false},
		{"over HTTPS", "https://192.168.7.9/dns-query", ".", true, false, false},
		{"rescue, public name", "192.168.7.9:53", ".", true, true, true},
		{"rescue, name that may be the tailnet's", "192.168.7.9:53", ".", false, true, false},
	} {
		for _, family := range []string{"udp", "tcp"} {
			for _, routeUp := range []bool{false, true} {
				t.Run(tt.desc+"/"+family, func(t *testing.T) {
					dnsRescueResolversOnce.Do(func() {})
					old := dnsRescueResolversLazy
					dnsRescueResolversLazy = nil
					defer func() { dnsRescueResolversLazy = old }()
					upstream := tt.upstream
					if tt.rescue {
						dnsRescueResolversLazy = []*dnstype.Resolver{{Addr: tt.upstream}}
						upstream = "192.0.2.54:53"
					}

					g := &tsdial.ExitGuard{Allow: []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24")}}
					g.SetTailnet(func(ip netip.Addr) (in, known bool) { return ip.String() == "192.168.7.1", true })
					g.SetPublicName(func(string) bool { return tt.public })
					g.SetPrefs(true, false)
					f, viaNetstack := guardedForwarder(t, g, func(netip.Addr) bool { return routeUp })
					f.dialer.SetRoutes([]netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")}, nil)
					var direct atomic.Int32
					f.dialer.SetSystemDialerForTest(func(context.Context, string, string) (net.Conn, error) {
						direct.Add(1)
						return nil, errors.New("test: direct")
					})
					f.setRoutes(map[dnsname.FQDN][]*dnstype.Resolver{tt.suffix: {{Addr: upstream}}}, true)

					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					f.forwardWithDestChan(ctx, packet{
						bs: makeTestRequest(t, name, dns.TypeA, 0), family: family, addr: netip.MustParseAddrPort("127.0.0.1:12345"),
					}, make(chan *Response, 1))
					if got := direct.Load() > 0; got != tt.wantDirect {
						t.Errorf("route %v: asked directly: %v, want %v", routeUp, got, tt.wantDirect)
					}
					wantNetstack := routeUp && (!tt.wantDirect || tt.rescue)
					if got := viaNetstack.Load() > 0; got != wantNetstack {
						t.Errorf("route %v: asked through Tailscale: %v, want %v", routeUp, got, wantNetstack)
					}
				})
			}
		}
	}
}

// Without an exit node every name may go to a server in an allowed network, as
// to any other server.
func TestExitAllowUpstreamWithoutExitNode(t *testing.T) {
	g := &tsdial.ExitGuard{Allow: []netip.Prefix{netip.MustParsePrefix("100.90.0.0/16")}}
	g.SetPrefs(false, false)
	f, _ := guardedForwarder(t, g, none)
	server := netip.MustParseAddrPort("100.90.0.9:53")
	if c, err := f.dialUDP(context.Background(), server); err == nil {
		c.Close()
		t.Error("allowed before the tailnet's addresses are known")
	}
	g.SetTailnet(func(netip.Addr) (in, known bool) { return false, true })
	c, err := f.dialUDP(context.Background(), server) // only a socket, nothing is sent
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
