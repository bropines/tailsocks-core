// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func routedOnly(ips ...string) func(netip.Addr) bool {
	m := map[netip.Addr]bool{}
	for _, ip := range ips {
		m[netip.MustParseAddr(ip)] = true
	}
	return func(ip netip.Addr) bool { return m[ip] }
}

func up(v bool) func() bool { return func() bool { return v } }

// The switch turned off is a nil guard: it allows everything.
func TestExitGuardOffAllowsEverything(t *testing.T) {
	var g *ExitGuard
	g.SetPrefs(true, false)
	g.ExpectExitNode()
	g.PrefsEdited(true)
	g.SetRoutes(routedOnly(), up(false))
	if g.Enforcing() || g.ExitRouteUp() {
		t.Fatal("a nil guard enforces")
	}
	for _, ip := range []string{"1.1.1.1", "100.64.0.9", "fd7a:115c:a1e0::9", "192.168.1.1", "2001:db8::1", "127.0.0.1"} {
		if err := g.CheckDial(netip.MustParseAddr(ip)); err != nil {
			t.Errorf("CheckDial(%s) = %v", ip, err)
		}
		if err := g.checkDirect(netip.MustParseAddr(ip)); err != nil {
			t.Errorf("checkDirect(%s) = %v", ip, err)
		}
	}
	if err := g.checkResolve("example.com"); err != nil {
		t.Errorf("checkResolve = %v", err)
	}
	if (&Dialer{}).guardedResolver("example.com") != nil {
		t.Error("a dialer without a guard replaces the resolver")
	}
}

func TestExitGuardDecides(t *testing.T) {
	const (
		public, public6 = "1.1.1.1", "2606:4700::1111"
		lan, lan6, link = "192.168.1.1", "fd00::1", "169.254.1.1"
		peer, stranger  = "100.64.0.1", "100.64.0.9"
		stranger6       = "fd7a:115c:a1e0::9"
		mapped, loop    = "::ffff:1.1.1.1", "127.0.0.1"
	)
	tests := []struct {
		name    string
		setup   func(*ExitGuard)
		allowed []string
		refused []string
	}{
		{"before the prefs are loaded", func(g *ExitGuard) {},
			[]string{loop, peer}, []string{public, public6, lan, stranger}},
		{"no exit node", func(g *ExitGuard) { g.SetPrefs(false, false) },
			[]string{loop, peer, public, public6, lan, lan6, link}, []string{stranger, stranger6}},
		{"exit node without a route", func(g *ExitGuard) { g.SetPrefs(true, false) },
			[]string{loop, peer}, []string{public, public6, mapped, lan, lan6, link, stranger, stranger6}},
		{"exit node without a route, LAN access", func(g *ExitGuard) { g.SetPrefs(true, true) },
			[]string{loop, peer, lan, lan6, link}, []string{public, public6, stranger, stranger6}},
		{"foreign CGNAT allowed", func(g *ExitGuard) { g.AllowCGNAT = true; g.SetPrefs(true, false) },
			[]string{loop, peer, stranger}, []string{public, lan, stranger6}},
		{"exit node cleared", func(g *ExitGuard) { g.SetPrefs(true, false); g.SetPrefs(false, false) },
			[]string{public, lan}, []string{stranger}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &ExitGuard{}
			g.SetRoutes(routedOnly(peer), up(false))
			tt.setup(g)
			for _, ip := range tt.allowed {
				if err := g.CheckDial(netip.MustParseAddr(ip)); err != nil {
					t.Errorf("CheckDial(%s) = %v, want allowed", ip, err)
				}
			}
			for _, ip := range tt.refused {
				if err := g.CheckDial(netip.MustParseAddr(ip)); err == nil {
					t.Errorf("CheckDial(%s) allowed, want refused", ip)
				}
			}
		})
	}
}

// An exit node picked while disconnected holds until the daemon is told.
func TestExitGuardExpectsTheAppsExitNode(t *testing.T) {
	public := netip.MustParseAddr("1.1.1.1")
	g := &ExitGuard{}
	g.ExpectExitNode()
	g.SetPrefs(false, false) // the daemon's stored prefs: none
	if g.CheckDial(public) == nil {
		t.Fatal("dialed directly before the app's exit node arrived")
	}
	// The app's choice arrives.
	g.PrefsEdited(true)
	g.SetPrefs(true, false)
	if g.CheckDial(public) == nil {
		t.Fatal("dialed directly with the exit node selected")
	}

	// The choice was cleared meanwhile: an edit that changes nothing has no
	// SetPrefs after it, and must release the guard all the same.
	g = &ExitGuard{}
	g.ExpectExitNode()
	g.SetPrefs(false, false)
	g.PrefsEdited(false)
	if err := g.CheckDial(public); err != nil {
		t.Fatalf("still blocked after the exit node was cleared: %v", err)
	}
	g.SetPrefs(false, false)
	if err := g.CheckDial(public); err != nil {
		t.Fatalf("blocked again: %v", err)
	}
}

// OnState follows each change of the selection, the first one included, and
// nothing else.
func TestExitGuardReportsChanges(t *testing.T) {
	var got []bool
	g := &ExitGuard{}
	g.OnState = func() { got = append(got, g.Enforcing()) }
	g.SetPrefs(false, false)
	g.SetPrefs(false, true)
	g.SetPrefs(true, true)
	g.SetPrefs(true, false)
	g.PrefsEdited(false)
	g.SetPrefs(false, false)
	if want := []bool{false, true, false}; !slices.Equal(got, want) {
		t.Errorf("OnState saw %v, want %v", got, want)
	}
}

// listenTCP counts the connections that reach it.
func listenTCP(t *testing.T) (netip.AddrPort, chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan struct{}, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
			got <- struct{}{}
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String()), got
}

// UserDial: refused without a route, through netstack with one, untouched
// with the switch off.
func TestUserDialExitGuard(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errNetstack := errors.New("went through netstack")
	newDialer := func(routed func(netip.Addr) bool, g *ExitGuard) *Dialer {
		return &Dialer{
			UseNetstackForIP: routed,
			NetstackDialTCP:  func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errNetstack },
			NetstackDialUDP:  func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errNetstack },
			ExitGuard:        g,
		}
	}
	for _, network := range []string{"tcp", "udp"} {
		g := &ExitGuard{}
		g.SetRoutes(routedOnly(), up(false))
		g.SetPrefs(true, false)
		if _, err := newDialer(routedOnly(), g).UserDial(ctx, network, "192.0.2.1:80"); !errors.Is(err, ErrExitGuard) {
			t.Errorf("%s without a route: %v, want ErrExitGuard", network, err)
		}
		if _, err := newDialer(routedOnly("192.0.2.1"), g).UserDial(ctx, network, "192.0.2.1:80"); !errors.Is(err, errNetstack) {
			t.Errorf("%s with a route: %v, want netstack", network, err)
		}
		if _, err := newDialer(routedOnly(), g).UserDial(ctx, network, "100.64.0.9:80"); !errors.Is(err, ErrExitGuardTailnet) {
			t.Errorf("%s to an unknown tailnet address: %v, want ErrExitGuardTailnet", network, err)
		}
	}

	// A route that appears between netstack's answer and the check is not
	// permission for a direct dial.
	g := &ExitGuard{}
	g.SetRoutes(routedOnly("192.0.2.1"), up(true))
	g.SetPrefs(true, false)
	if _, err := newDialer(routedOnly(), g).UserDial(ctx, "tcp", "192.0.2.1:80"); !errors.Is(err, ErrExitGuard) {
		t.Errorf("late route: %v, want ErrExitGuard", err)
	}

	// The device itself is always reachable, with the switch on or off.
	for _, g := range []*ExitGuard{nil, {}} {
		addr, got := listenTCP(t)
		c, err := newDialer(routedOnly(), g).UserDial(ctx, "tcp", addr.String())
		if err != nil {
			t.Fatalf("loopback, guard %v: %v", g != nil, err)
		}
		c.Close()
		<-got
	}
}

// Without a route not even the name is looked up; with one, and an exit node
// that serves no DNS, the lookup goes through netstack.
func TestUserDialExitGuardNames(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var asked []netip.AddrPort
	blocked := 0
	dialUDP := func(_ context.Context, ipp netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("unexpected UDP dial")
	}
	g := &ExitGuard{
		Resolvers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")},
		OnBlock:   func() { blocked++ },
	}
	g.SetPrefs(true, false)
	g.SetRoutes(routedOnly(), up(false))
	d := &Dialer{
		UseNetstackForIP: routedOnly(),
		NetstackDialTCP:  func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errors.New("unexpected") },
		NetstackDialUDP:  dialUDP,
		ExitGuard:        g,
	}
	if _, err := d.userDialResolveAll(ctx, "tcp4", "name.example:80"); !errors.Is(err, ErrExitGuard) {
		t.Fatalf("without a route: %v, want ErrExitGuard", err)
	}
	if blocked != 1 {
		t.Errorf("OnBlock called %d times, want 1", blocked)
	}
	if _, err := d.userDialResolveAll(ctx, "tcp4", "localhost:80"); err != nil {
		t.Errorf("localhost: %v", err)
	}

	// The exit node is back.
	g.SetRoutes(routedOnly("192.0.2.53"), up(true))
	d.UseNetstackForIP = routedOnly("192.0.2.53")
	d.NetstackDialUDP = func(_ context.Context, ipp netip.AddrPort) (net.Conn, error) {
		asked = append(asked, ipp)
		client, server := net.Pipe()
		go answerDNS(t, server)
		return client, nil
	}
	ipps, err := d.userDialResolveAll(ctx, "tcp4", "name.example:80")
	if err != nil {
		t.Fatalf("with a route: %v", err)
	}
	if len(ipps) != 1 || ipps[0].String() != "203.0.113.5:80" {
		t.Errorf("resolved to %v", ipps)
	}
	if len(asked) == 0 || asked[0] != g.Resolvers[0] {
		t.Errorf("asked %v, want %v", asked, g.Resolvers[0])
	}
}

// A proxy client's name is asked directly only when the person allowed it, the
// name is a public one, the exit node's route is up and its way failed — and
// only after that. NXDOMAIN is an answer.
func TestUserDialDirectDNS(t *testing.T) {
	const name = "name.example"
	server := netip.MustParseAddrPort("192.0.2.53:53")
	for _, tt := range []struct {
		desc       string
		option     bool
		public     bool
		routeUp    bool
		selected   bool
		exit       dnsmessage.RCode // what the exit node's way answers; -1 to fail
		wantDirect bool
		wantIP     string
	}{
		{"exit node's way fails", true, true, true, true, rcodeFail, true, "203.0.113.5"},
		{"SERVFAIL through the exit node", true, true, true, true, dnsmessage.RCodeServerFailure, true, "203.0.113.5"},
		{"answered through the exit node", true, true, true, true, dnsmessage.RCodeSuccess, false, "203.0.113.5"},
		{"NXDOMAIN through the exit node", true, true, true, true, dnsmessage.RCodeNameError, false, ""},
		{"option off", false, true, true, true, rcodeFail, false, ""},
		{"not a public name", true, false, true, true, rcodeFail, false, ""},
		{"no route: the connection could not follow", true, true, false, true, rcodeFail, false, ""},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			var mu sync.Mutex
			var order []string
			note := func(s string) {
				mu.Lock()
				defer mu.Unlock()
				order = append(order, s)
			}
			g := &ExitGuard{
				DirectDNS:   tt.option,
				Resolvers:   []netip.AddrPort{netip.MustParseAddrPort("100.64.0.53:53"), server},
				OnDirectDNS: func() { note("reported") },
			}
			g.SetPrefs(tt.selected, false)
			g.SetRoutes(func(netip.Addr) bool { return tt.routeUp }, up(tt.routeUp))
			g.SetPublicName(func(n string) bool { return tt.public && n == name })
			exitDial := func(context.Context, netip.AddrPort) (net.Conn, error) {
				note("exit")
				if tt.exit == rcodeFail {
					return nil, errors.New("test: the exit node does not answer")
				}
				client, srv := net.Pipe()
				go answerDNSWith(t, srv, tt.exit)
				return client, nil
			}
			d := &Dialer{
				UseNetstackForIP: func(netip.Addr) bool { return tt.routeUp },
				NetstackDialTCP:  exitDial,
				NetstackDialUDP:  exitDial,
				ExitGuard:        g,
			}
			d.SetSystemDialerForTest(func(_ context.Context, _, addr string) (net.Conn, error) {
				note("direct")
				if addr != server.String() {
					t.Errorf("asked %s directly, want %s", addr, server)
				}
				client, srv := net.Pipe()
				go answerDNSWith(t, srv, dnsmessage.RCodeSuccess)
				return client, nil
			})
			ipps, err := d.userDialResolveAll(ctx, "tcp4", name+":80")
			if tt.wantIP == "" {
				if err == nil {
					t.Errorf("resolved to %v, want an error", ipps)
				}
			} else if err != nil || len(ipps) != 1 || ipps[0].Addr().String() != tt.wantIP {
				t.Errorf("resolved to %v, %v; want %s", ipps, err, tt.wantIP)
			}
			mu.Lock()
			defer mu.Unlock()
			first := slices.Index(order, "direct")
			if (first >= 0) != tt.wantDirect {
				t.Errorf("direct question: %v, want %v (%v)", first >= 0, tt.wantDirect, order)
			}
			if tt.wantDirect {
				if slices.Contains(order[first:], "exit") || !slices.Contains(order[:first], "exit") || order[first-1] != "reported" {
					t.Errorf("order %v: want the exit node's way, the report, then the direct question", order)
				}
			}
		})
	}
}

// A direct question does not open the way for the connection it is for.
func TestDirectDNSAllowsNoConnection(t *testing.T) {
	g := &ExitGuard{DirectDNS: true}
	g.SetPublicName(func(string) bool { return true })
	g.SetPrefs(true, false)
	if err := g.CheckDial(netip.MustParseAddr("1.1.1.1")); err != ErrExitGuard {
		t.Errorf("CheckDial = %v, want ErrExitGuard", err)
	}
	g.SetPrefs(false, false)
	if g.MayAskDirectly("name.example") {
		t.Error("applies with no exit node selected")
	}
	g = &ExitGuard{DirectDNS: true}
	if g.MayAskDirectly("name.example") {
		t.Error("applies before the network map's names are known")
	}
	var off *ExitGuard
	off.SetPublicName(func(string) bool { return true })
	off.AskingDirectly()
	if off.MayAskDirectly("name.example") || off.DirectResolvers() != nil {
		t.Error("applies with the kill switch off")
	}
}

const rcodeFail = dnsmessage.RCode(0xfff)

// answerDNS answers one query of the stream form (a pipe is no PacketConn).
func answerDNS(t *testing.T, c net.Conn) { answerDNSWith(t, c, dnsmessage.RCodeSuccess) }

func answerDNSWith(t *testing.T, c net.Conn, rcode dnsmessage.RCode) {
	defer c.Close()
	buf := make([]byte, 2048)
	n := 0
	for n < 2 || n < 2+int(buf[0])<<8+int(buf[1]) {
		m, err := c.Read(buf[n:])
		if err != nil {
			return
		}
		n += m
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(buf[2:n]); err != nil {
		t.Errorf("query: %v", err)
		return
	}
	msg.Response, msg.RecursionAvailable, msg.Additionals = true, true, nil
	msg.RCode = rcode
	if rcode == dnsmessage.RCodeSuccess {
		msg.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 5}},
		}}
	}
	out, err := msg.Pack()
	if err != nil {
		t.Errorf("answer: %v", err)
		return
	}
	c.Write(append([]byte{byte(len(out) >> 8), byte(len(out))}, out...))
}

// A direct question goes out over UDP. The Go resolver writes it as over TCP,
// with its length in front, unless it sees a net.PacketConn. No server answers
// that. net.Pipe has no datagrams, so TestUserDialDirectDNS cannot see it.
func TestDirectDNSOverUDP(t *testing.T) {
	const name = "name.example"
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	broken := make(chan []byte, 100)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if err := msg.Unpack(buf[:n]); err != nil || len(msg.Questions) != 1 {
				select {
				case broken <- append([]byte(nil), buf[:min(n, 4)]...):
				default:
				}
				continue
			}
			msg.Response, msg.RecursionAvailable, msg.Additionals = true, true, nil
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 5}},
			}}
			if out, err := msg.Pack(); err == nil {
				pc.WriteToUDP(out, from)
			}
		}
	}()

	g := &ExitGuard{DirectDNS: true, Resolvers: []netip.AddrPort{pc.LocalAddr().(*net.UDPAddr).AddrPort()}}
	g.SetPrefs(true, false)
	g.SetRoutes(func(netip.Addr) bool { return true }, up(true))
	g.SetPublicName(func(n string) bool { return n == name })
	fails := func(context.Context, netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("test: the exit node does not answer")
	}
	d := &Dialer{
		UseNetstackForIP: func(netip.Addr) bool { return true },
		NetstackDialTCP:  fails, NetstackDialUDP: fails, ExitGuard: g,
	}
	d.SetSystemDialerForTest((&net.Dialer{}).DialContext)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ipps, err := d.userDialResolveAll(ctx, "tcp4", name+":80")
	if err != nil || len(ipps) != 1 || ipps[0].Addr().String() != "203.0.113.5" {
		t.Errorf("resolved to %v, %v", ipps, err)
	}
	select {
	case b := <-broken:
		t.Errorf("a datagram is no DNS message, it starts with %x", b)
	default:
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if n := len(d.activeSysConns); n != 0 {
		t.Errorf("%d connections are still kept track of", n)
	}
}
