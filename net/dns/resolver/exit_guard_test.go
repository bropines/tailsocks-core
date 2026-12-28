// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package resolver

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus/eventbustest"
)

// guardedForwarder is a forwarder whose upstreams no peer routes unless
// routed says so. Dials through netstack are counted and fail.
func guardedForwarder(t *testing.T, g *tsdial.ExitGuard, routed func(netip.Addr) bool) (*forwarder, *atomic.Int32) {
	t.Helper()
	logf := tstest.WhileTestRunningLogger(t)
	bus := eventbustest.NewBus(t)
	netMon, err := netmon.New(bus, logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { netMon.Close() })
	var viaNetstack atomic.Int32
	dial := func(context.Context, netip.AddrPort) (net.Conn, error) {
		viaNetstack.Add(1)
		return nil, errors.New("test netstack")
	}
	d := &tsdial.Dialer{UseNetstackForIP: routed, NetstackDialTCP: dial, NetstackDialUDP: dial, ExitGuard: g}
	d.SetNetMon(netMon)
	d.SetBus(bus)
	g.SetRoutes(routed, func() bool { return routed(netip.MustParseAddr("192.0.2.1")) })
	return newForwarder(logf, netMon, nil, d, health.NewTracker(bus), nil), &viaNetstack
}

func none(netip.Addr) bool { return false }
func all(netip.Addr) bool  { return true }

// Every way to an upstream refuses without a route and takes netstack with
// one: UDP, TCP, DoH to a known provider and the exit node's peerAPI.
func TestExitGuardUpstreams(t *testing.T) {
	upstream := netip.MustParseAddrPort("192.0.2.53:53")
	request := makeTestRequest(t, "name.example.", dns.TypeA, 0)
	ways := map[string]func(context.Context, *forwarder) error{
		"udp": func(ctx context.Context, f *forwarder) error {
			c, err := f.dialUDP(ctx, upstream)
			if err == nil {
				c.Close()
			}
			return err
		},
		"tcp": func(ctx context.Context, f *forwarder) error {
			fq := &forwardQuery{packet: request, family: "tcp"}
			_, err := f.sendTCP(ctx, fq, resolverAndDelay{name: &dnstype.Resolver{Addr: upstream.String()}})
			return err
		},
		"doh": func(ctx context.Context, f *forwarder) error {
			fq := &forwardQuery{packet: request, family: "udp"}
			_, err := f.send(ctx, fq, resolverAndDelay{name: &dnstype.Resolver{Addr: "https://192.0.2.53/dns-query"}})
			return err
		},
	}
	for name, way := range ways {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			for _, state := range []string{"selected", "unknown"} {
				g := &tsdial.ExitGuard{}
				if state == "selected" {
					g.SetPrefs(true, false)
				}
				f, _ := guardedForwarder(t, g, none)
				if err := way(ctx, f); err == nil || !strings.Contains(err.Error(), tsdial.ErrExitGuard.Error()) {
					t.Errorf("%s, no route: %v, want the guard's refusal", state, err)
				}
			}

			g := &tsdial.ExitGuard{}
			g.SetPrefs(true, false)
			f, viaNetstack := guardedForwarder(t, g, all)
			if err := way(ctx, f); err == nil || viaNetstack.Load() == 0 {
				t.Errorf("with a route: err %v, %d netstack dials", err, viaNetstack.Load())
			}
		})
	}

	// The peerAPI of an exit node that is gone.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g := &tsdial.ExitGuard{}
	g.SetPrefs(true, false)
	f, _ := guardedForwarder(t, g, none)
	_, err := f.send(ctx, &forwardQuery{packet: request, family: "udp"},
		resolverAndDelay{name: &dnstype.Resolver{Addr: "http://100.64.0.9:1234/dns-query"}})
	if err == nil || !strings.Contains(err.Error(), tsdial.ErrExitGuardTailnet.Error()) {
		t.Errorf("peerAPI: %v, want the guard's refusal", err)
	}
}

// The rescue to the fallback servers is an upstream like any other.
func TestExitGuardStopsTheRescue(t *testing.T) {
	request := makeTestRequest(t, "name.example.", dns.TypeA, 0)
	dnsRescueResolversOnce.Do(func() {})
	old := dnsRescueResolversLazy
	dnsRescueResolversLazy = []*dnstype.Resolver{{Addr: "192.0.2.53:53"}}
	defer func() { dnsRescueResolversLazy = old }()

	g := &tsdial.ExitGuard{}
	g.SetPrefs(true, false)
	f, viaNetstack := guardedForwarder(t, g, none)
	servfail := makeTestResponse(t, "name.example.", dns.RCodeServerFailure)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if res := f.dnsRescue(ctx, &forwardQuery{packet: request, family: "udp"}, "name.example.", servfail, nil, true); res != nil {
		t.Error("the rescue answered without a route")
	}
	if n := viaNetstack.Load(); n != 0 {
		t.Errorf("%d queries were sent", n)
	}
}

// With the switch off, and with it on but no exit node selected, an upstream
// is asked directly as before, over UDP and TCP, and its DoH client is the
// one kept under the plain key.
func TestExitGuardLeavesOtherQueriesAlone(t *testing.T) {
	request := makeTestRequest(t, "name.example.", dns.TypeA, 0)
	response := makeTestResponse(t, "name.example.", dns.RCodeSuccess)
	for name, g := range map[string]*tsdial.ExitGuard{"off": nil, "no exit node": {}} {
		for _, family := range []string{"udp", "tcp"} {
			t.Run(name+"/"+family, func(t *testing.T) {
				g.SetPrefs(false, false)
				var asked atomic.Int32
				port := runDNSServer(t, nil, response, func(bool, []byte) { asked.Add(1) })
				res, err := runTestQueryWithFamily(t, request, family, func(f *forwarder) {
					f.dialer.ExitGuard = g
					if key := f.guardDoHKey("https://dns.example/"); key != "https://dns.example/" {
						t.Errorf("DoH client key changed to %q", key)
					}
				}, port)
				if err != nil || len(res) == 0 || asked.Load() == 0 {
					t.Errorf("answer %d bytes, err %v, server asked %d times", len(res), err, asked.Load())
				}
			})
		}
	}
}

// A DoH client made before an exit node was selected does not serve after.
func TestExitGuardSeparatesDoHClients(t *testing.T) {
	g := &tsdial.ExitGuard{}
	g.SetPrefs(false, false)
	f, _ := guardedForwarder(t, g, none)
	r := &dnstype.Resolver{Addr: "https://192.0.2.53/dns-query"}
	before, _ := f.getDoHClientForResolver(r)
	g.SetPrefs(true, false)
	during, _ := f.getDoHClientForResolver(r)
	g.SetPrefs(false, false)
	after, _ := f.getDoHClientForResolver(r)
	if before == nil || during == nil || before == during {
		t.Error("the direct client is used with an exit node selected")
	}
	if before != after {
		t.Error("the direct client was not kept")
	}
}

// A name goes to the device's own network only when the person allowed it, it
// is a public one on the default route, and the exit node's way has failed or
// kept silent — never before, and never beside it.
func TestExitGuardDirectDNS(t *testing.T) {
	const name = "name.example."
	server := netip.MustParseAddrPort("192.0.2.53:53")
	answer := makeTestResponse(t, name, dns.RCodeSuccess, netip.MustParseAddr("203.0.113.5"))
	dnsRescueResolversOnce.Do(func() {})
	old := dnsRescueResolversLazy
	dnsRescueResolversLazy = nil // the rescue has its own test
	defer func() { dnsRescueResolversLazy = old }()

	for _, tt := range []struct {
		desc       string
		option     bool
		public     bool
		selected   bool
		suffix     dnsname.FQDN
		silent     bool // the exit node's way hangs, rather than fails
		wantDirect bool
	}{
		{"exit node's way fails", true, true, true, ".", false, true},
		{"exit node's way is silent", true, true, true, ".", true, true},
		{"option off", false, true, true, ".", false, false},
		{"not a public name", true, false, true, ".", false, false},
		{"split DNS", true, true, true, "example.", false, false},
	} {
		for _, family := range []string{"udp", "tcp"} {
			t.Run(tt.desc+"/"+family, func(t *testing.T) {
				var direct, reported atomic.Int32
				g := &tsdial.ExitGuard{
					DirectDNS:   tt.option,
					Resolvers:   []netip.AddrPort{server},
					OnDirectDNS: func() { reported.Add(1) },
				}
				g.SetPrefs(tt.selected, false)
				g.SetPublicName(func(string) bool { return tt.public })
				f, _ := guardedForwarder(t, g, all)
				exit := func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
					// The UDP/TCP race waits as long as the exit node's way
					// may take, so its TCP half can start just as it is
					// cancelled. Netstack sends nothing for a dial that is,
					// and by now this test may be over.
					if direct.Load() > 0 && ctx.Err() == nil { // in this order
						t.Error("the exit node's way was tried after the direct question")
					}
					if tt.silent {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return nil, errors.New("test: no answer")
				}
				f.dialer.NetstackDialTCP, f.dialer.NetstackDialUDP = exit, exit
				f.dialer.SetSystemDialerForTest(func(_ context.Context, network, addr string) (net.Conn, error) {
					direct.Add(1)
					if addr != server.String() {
						t.Errorf("asked %s directly", addr)
					}
					client, srv := net.Pipe()
					go func() {
						defer srv.Close()
						buf := make([]byte, 4096)
						n, err := srv.Read(buf)
						if err != nil {
							return
						}
						out := bytes.Clone(answer)
						if strings.HasPrefix(network, "tcp") {
							copy(out, buf[2:4])
							srv.Write(append([]byte{byte(len(out) >> 8), byte(len(out))}, out...))
						} else if n >= 2 {
							copy(out, buf[:2])
							srv.Write(out)
						}
					}()
					return client, nil
				})
				f.setRoutes(map[dnsname.FQDN][]*dnstype.Resolver{tt.suffix: {{Addr: "198.51.100.1:53"}}}, true)

				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				got := make(chan *Response, 1)
				err := f.forwardWithDestChan(ctx, packet{
					bs: makeTestRequest(t, name, dns.TypeA, 0), family: family, addr: netip.MustParseAddrPort("127.0.0.1:12345"),
				}, got)
				var res []byte
				select {
				case p := <-got:
					res = p.Bs
				default:
				}
				if tt.wantDirect {
					if len(res) == 0 || getRCode(res) != dns.RCodeSuccess {
						t.Errorf("answer %x, err %v; want the direct one", res, err)
					}
				} else if len(res) > 0 && getRCode(res) != dns.RCodeServerFailure {
					t.Errorf("rcode %v, want SERVFAIL", getRCode(res))
				}
				if (direct.Load() > 0) != tt.wantDirect || (reported.Load() > 0) != tt.wantDirect {
					t.Errorf("%d direct questions, %d reported; want them: %v", direct.Load(), reported.Load(), tt.wantDirect)
				}
			})
		}
	}
}

// A refusal and NXDOMAIN are answers; only a failure may be asked directly,
// and then only with the option on.
func TestExitGuardDirectDNSKeepsAnswers(t *testing.T) {
	dnsRescueResolversOnce.Do(func() {})
	old := dnsRescueResolversLazy
	dnsRescueResolversLazy = nil
	defer func() { dnsRescueResolversLazy = old }()
	const name = "name.example."
	for _, rcode := range []dns.RCode{dns.RCodeSuccess, dns.RCodeNameError, dns.RCodeRefused} {
		g := &tsdial.ExitGuard{DirectDNS: true, Resolvers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}}
		g.SetPrefs(true, false)
		g.SetPublicName(func(string) bool { return true })
		f, _ := guardedForwarder(t, g, all)
		f.dialer.SetSystemDialerForTest(func(context.Context, string, string) (net.Conn, error) {
			t.Errorf("%v: asked directly", rcode)
			return nil, errors.New("unexpected")
		})
		fq := &forwardQuery{packet: makeTestRequest(t, name, dns.TypeA, 0), family: "udp"}
		if res := f.lastResort(context.Background(), fq, name, makeTestResponse(t, name, rcode), nil, true); res != nil {
			t.Errorf("%v was replaced", rcode)
		}
	}
}
