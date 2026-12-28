// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy && !ts_omit_netstack

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/health"
	"tailscale.com/net/lanaddr"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/net/tstun"
	"tailscale.com/proxymap"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/magicsock"
	"tailscale.com/wgengine/netstack"
)

func TestLANConfig(t *testing.T) {
	const good = `{"addresses":[{"interface":"en0","address":"192.168.1.5"},{"interface":"en0","address":"fd12::5"}],"nodes":"/x"}`
	if cfg, err := parseLANConfig("", ""); cfg != nil || err != nil {
		t.Errorf("without it: %v, %v", cfg, err)
	}
	if cfg, err := parseLANConfig(good, "secret"); err != nil || len(cfg.Addresses) != 2 || cfg.Return || cfg.ThisComputer {
		t.Errorf("the control: %v, %v", cfg, err)
	}
	if _, err := parseLANConfig(good, ""); err == nil || !strings.Contains(err.Error(), "only with a password") {
		t.Errorf("without a password: %v", err)
	}
	for _, bad := range []string{
		"x", "{}", `{"addresses":[],"nodes":"/x"}`, strings.Replace(good, `,"nodes":"/x"`, "", 1),
		strings.Replace(good, `"nodes"`, `"unknown":1,"nodes"`, 1),
		strings.Replace(good, "192.168.1.5", "0.0.0.0", 1),
		strings.Replace(good, "192.168.1.5", "127.0.0.1", 1),
		strings.Replace(good, "192.168.1.5", "100.64.0.1", 1),
		strings.Replace(good, "192.168.1.5", "8.8.8.8", 1),
		strings.Replace(good, "192.168.1.5", "::", 1),
		strings.Replace(good, "fd12::5", "192.168.1.5", 1),
		strings.Replace(good, `"en0"`, `""`, 1),
	} {
		if cfg, err := parseLANConfig(bad, "secret"); err == nil {
			t.Errorf("%s is taken as %v", bad, cfg)
		}
	}
}

func TestListenLoopback(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "localhost:0"} {
		ln, err := listenLoopback(addr)
		if err != nil {
			t.Errorf("%s: %v", addr, err)
			continue
		}
		ln.Close()
	}
	for _, addr := range []string{":0", "0.0.0.0:0", "[::]:0", "192.168.1.5:0", "[::ffff:0.0.0.0]:0", "example.com:0", "0:0"} {
		if ln, err := listenLoopback(addr); !errors.Is(err, errProxyNotLoopback) {
			t.Errorf("%s: %v, %v", addr, ln, err)
		}
	}
}

// lanTest is a lanProxy in a network that does not exist. Its listeners are on
// 127.0.0.1, and their connections say that they are from that network.
type lanTest struct {
	t *testing.T
	p *lanProxy

	mu       sync.Mutex
	ifaces   []lanaddr.Interface
	kindErr  error
	known    error
	busy     uint16
	client   string                  // where the next connections are from
	lns      map[string]net.Listener // by address and port
	served   [][2]net.Listener
	changes  int
	nodes    string // the file
	routes   map[netip.Addr]lanRoute
	closed   []uint16
	logs     []string
	readErr  error
	udp      []string // where ports were opened
	onServed func(socks, http net.Listener)
}

type lanRoute struct {
	node key.NodePublic
	bits int
	self bool
}

var (
	lanV4 = lanaddr.Address{Interface: "en0", Addr: netip.MustParseAddr("192.168.1.5")}
	lanV6 = lanaddr.Address{Interface: "en0", Addr: netip.MustParseAddr("fd12::5")}
	lanBr = lanaddr.Address{Interface: "bridge100", Addr: netip.MustParseAddr("192.168.64.1")}
)

func newLANTest(t *testing.T, cfg lanConfig) *lanTest {
	fixture := &lanTest{t: t, lns: map[string]net.Listener{}, client: "192.168.1.9", routes: map[netip.Addr]lanRoute{}}
	fixture.nodes = filepath.Join(t.TempDir(), "nodes")
	fixture.home()
	if err := os.WriteFile(fixture.nodes, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Nodes = fixture.nodes
	if cfg.Addresses == nil {
		cfg.Addresses = []lanaddr.Address{lanV4}
	}
	logf := func(format string, args ...any) {
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		fixture.logs = append(fixture.logs, fmt.Sprintf(format, args...))
	}
	fixture.p = newLANProxy(logf, &cfg, 41001, 41002, func(socksLn, httpLn net.Listener) {
		fixture.mu.Lock()
		fixture.served = append(fixture.served, [2]net.Listener{socksLn, httpLn})
		on := fixture.onServed
		fixture.mu.Unlock()
		if on != nil {
			on(socksLn, httpLn)
		}
	})
	fixture.p.refuse = logf
	fixture.p.read = func() ([]lanaddr.Interface, error) {
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		return slices.Clone(fixture.ifaces), fixture.readErr
	}
	fixture.p.kindOf = func(lanaddr.Interface) (lanaddr.Kind, error) {
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		return lanaddr.Physical, fixture.kindErr
	}
	fixture.p.known = func() error {
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		return fixture.known
	}
	fixture.p.listen = fixture.listen
	fixture.p.udp = func(_ context.Context, i lanaddr.Interface, ip netip.Addr, _ func(lanaddr.Interface) (lanaddr.Kind, error)) (net.PacketConn, error) {
		fixture.set(func() { fixture.udp = append(fixture.udp, i.Name+" "+ip.String()) })
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}
	fixture.p.changed = func() {
		fixture.p.state() // without its lock
		fixture.mu.Lock()
		fixture.changes++
		fixture.mu.Unlock()
	}
	route := func(ip netip.Addr) (key.NodePublic, int, bool, bool) {
		r, ok := fixture.routes[ip]
		return r.node, r.bits, r.self, ok
	}
	closed := func() func(ipproto.Proto, uint16) bool {
		return func(_ ipproto.Proto, port uint16) bool { return slices.Contains(fixture.closed, port) }
	}
	proxyRoute.Store(&route)
	proxyClosed.Store(&closed)
	ownLANProxy.Store(fixture.p)
	t.Cleanup(func() {
		fixture.p.closeAll(lanProblem{lanClosedUnknown, errors.New("the test ends")})
		fixture.p.mu.Lock()
		if fixture.p.retry != nil {
			fixture.p.retry.Stop()
		}
		fixture.p.mu.Unlock()
		proxyRoute.Store(nil)
		proxyClosed.Store(nil)
		ownLANProxy.Store(nil)
	})
	return fixture
}

func (fixture *lanTest) set(f func()) {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	f()
}

func lanIface(name string, index int, addrs ...string) lanaddr.Interface {
	i := lanaddr.Interface{Name: name, Index: index, Up: true}
	for _, a := range addrs {
		i.Addrs = append(i.Addrs, netip.MustParsePrefix(a))
	}
	return i
}

// home puts this computer into the network where its addresses are.
func (fixture *lanTest) home() {
	fixture.ifaces = []lanaddr.Interface{
		lanIface("en0", 4, "192.168.1.5/24", "fd12::5/64"),
		lanIface("bridge100", 7, "192.168.64.1/24"),
		lanIface("utun3", 9, "100.64.0.1/32", "10.8.0.2/24"),
	}
}

func (fixture *lanTest) listen(_ context.Context, i lanaddr.Interface, ip netip.Addr, port uint16) (net.Listener, error) {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if port == fixture.busy {
		return nil, errors.New("it is in use")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	fixture.lns[netip.AddrPortFrom(ip, port).String()] = ln
	return &lanTestListener{ln, fixture, netip.AddrPortFrom(ip, port)}, nil
}

type lanTestListener struct {
	net.Listener
	fixture *lanTest
	at      netip.AddrPort
}

func (ln *lanTestListener) Accept() (net.Conn, error) {
	c, err := ln.Listener.Accept()
	if err != nil {
		return nil, err
	}
	ln.fixture.mu.Lock()
	defer ln.fixture.mu.Unlock()
	from := netip.AddrPortFrom(netip.MustParseAddr(ln.fixture.client), 50000)
	return &lanTestConn{c, ln.at, from}, nil
}

type lanTestConn struct {
	net.Conn
	local, remote netip.AddrPort
}

func (c *lanTestConn) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(c.local) }
func (c *lanTestConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.remote) }
func (c *lanTestConn) CloseRead() error     { return c.Conn.(*net.TCPConn).CloseRead() }
func (c *lanTestConn) CloseWrite() error    { return c.Conn.(*net.TCPConn).CloseWrite() }

// dial connects to a port of at as client, or returns nil if that is closed.
func (fixture *lanTest) dial(at lanaddr.Address, port uint16, client string) net.Conn {
	fixture.t.Helper()
	fixture.mu.Lock()
	fixture.client = client
	ln := fixture.lns[netip.AddrPortFrom(at.Addr, port).String()]
	fixture.mu.Unlock()
	if ln == nil {
		return nil
	}
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		return nil
	}
	fixture.t.Cleanup(func() { c.Close() })
	return c
}

// want checks which addresses are open, and why the others are not.
func (fixture *lanTest) want(what string, want ...string) {
	fixture.t.Helper()
	var got []string
	for _, a := range fixture.p.state().Addresses {
		if a.Open != (a.Closed == "") || a.Open != (a.Reason == "") {
			fixture.t.Errorf("%s: %+v", what, a)
		}
		got = append(got, a.Closed)
	}
	if !slices.Equal(got, want) {
		fixture.t.Errorf("%s: closed because of %q, not %q", what, got, want)
	}
}

// accepted reports whether a connection from client is served.
func (fixture *lanTest) accepted(at lanaddr.Address, client string) bool {
	fixture.t.Helper()
	fixture.mu.Lock()
	var ln net.Listener
	if n := len(fixture.served); n > 0 {
		ln = fixture.served[n-1][0]
	}
	fixture.mu.Unlock()
	c := fixture.dial(at, 41001, client)
	if c == nil || ln == nil {
		return false
	}
	got := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			got <- c
		}
	}()
	b := make([]byte, 1)
	ended := make(chan struct{})
	go func() { c.Read(b); close(ended) }()
	select {
	case s := <-got:
		s.Close()
		return true
	case <-ended:
		// Wake the goroutine above, as a client that is let in.
		if c := fixture.dial(at, 41001, "192.168.1.200"); c != nil {
			select {
			case s := <-got:
				s.Close()
			case <-time.After(5 * time.Second):
			}
		}
		return false
	case <-time.After(5 * time.Second):
		fixture.t.Fatalf("a connection from %s is neither accepted nor refused", client)
		return false
	}
}

// Only clients of the network get in. What any tailscaled on this computer
// passes on comes from an address of this computer: the first block is that.
func TestLANClients(t *testing.T) {
	fixture := newLANTest(t, lanConfig{})
	fixture.p.look(true)
	fixture.want("at home", "")
	for _, from := range []string{
		"192.168.1.5", "10.8.0.2", "192.168.64.1", "127.0.0.1", "::ffff:192.168.1.5", "fd12::5",
		"100.64.0.1", "100.64.0.9", "fd7a:115c:a1e0::9", "::ffff:100.64.0.9",
	} {
		if fixture.accepted(lanV4, from) {
			t.Errorf("%s got in", from)
		}
	}
	if !fixture.accepted(lanV4, "192.168.1.9") { // the control
		t.Error("a device of the network did not get in")
	}
}

// When the address goes away or moves, it is closed and its connections end.
// It stays closed when it is back, unless the user wanted otherwise. Nothing
// else is ever opened.
func TestLANAddressGoes(t *testing.T) {
	gone := func(fixture *lanTest) {
		fixture.ifaces = []lanaddr.Interface{lanIface("en0", 4, "192.168.77.5/24"), lanIface("bridge100", 7, "192.168.64.1/24")}
	}
	for _, ret := range []bool{false, true} {
		for what, change := range map[string]func(fixture *lanTest){
			"gone":           gone,
			"on another one": func(fixture *lanTest) { fixture.ifaces[0].Name = "en5" },
			"also on a VPN": func(fixture *lanTest) {
				fixture.ifaces[2].Addrs = append(fixture.ifaces[2].Addrs, fixture.ifaces[0].Addrs[0])
			},
			"another, same name":   func(fixture *lanTest) { fixture.ifaces[0].Index = 44 },
			"the interface is off": func(fixture *lanTest) { fixture.ifaces[0].Up = false },
		} {
			fixture := newLANTest(t, lanConfig{Return: ret, Addresses: []lanaddr.Address{lanV4, lanBr}})
			fixture.p.look(true)
			fixture.want(what, "", "")
			c := fixture.dial(lanV4, 41001, "192.168.1.9")
			sc, err := fixture.served[0][0].Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer sc.Close()

			fixture.set(func() { change(fixture) })
			fixture.p.networkChanged(false)
			fixture.want(what, lanClosedAddress, "")
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("%s: the connection goes on: %v", what, err)
			}
			if c := fixture.dial(lanV4, 41001, "192.168.1.9"); c != nil {
				t.Errorf("%s: the port is still open", what)
			}

			fixture.set(fixture.home)
			fixture.p.networkChanged(false)
			back := lanClosedAddress
			if ret {
				back = ""
			}
			fixture.want(what+", and back", back, "")
			for addr := range fixture.lns {
				if !strings.HasPrefix(addr, "192.168.1.5:") && !strings.HasPrefix(addr, "192.168.64.1:") {
					t.Errorf("%s: %s was opened", what, addr)
				}
			}
			fixture.p.closeAll(lanProblem{lanClosedUnknown, errors.New("next")})
		}
	}
}

// Nothing has to say that the network changed: a connection finds it out.
func TestLANAskedForEachConnection(t *testing.T) {
	for what, tt := range map[string]struct {
		change func(fixture *lanTest)
		why    string
	}{
		"address": {func(fixture *lanTest) { fixture.ifaces[0].Addrs = nil }, lanClosedAddress},
		"policy":  {func(fixture *lanTest) { fixture.known = errors.New("no file") }, lanClosedPolicy},
		"unknown": {func(fixture *lanTest) { fixture.readErr = errors.New("no answer") }, lanClosedUnknown},
		"control": {func(fixture *lanTest) {}, ""},
	} {
		fixture := newLANTest(t, lanConfig{})
		fixture.p.look(true)
		fixture.set(func() { tt.change(fixture) })
		c := fixture.dial(lanV4, 41001, "192.168.1.9")
		accepted := make(chan error, 1)
		go func() { _, err := fixture.served[0][0].Accept(); accepted <- err }()
		select {
		case err := <-accepted:
			if (err == nil) != (tt.why == "") {
				t.Errorf("%s: %v", what, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: neither accepted nor closed", what)
		}
		c.Close()
		fixture.want(what, tt.why)
	}
}

// Another address of the same interface going away means that this may be
// another network. Sleep may have the same reason.
func TestLANNetworkAndSleep(t *testing.T) {
	for _, ret := range []bool{false, true} {
		both := []lanaddr.Address{lanV4, lanV6, lanBr}
		fixture := newLANTest(t, lanConfig{Return: ret, Addresses: both})
		fixture.p.look(true)
		fixture.want("at home", "", "", "")
		fixture.set(func() { fixture.ifaces[0].Addrs = fixture.ifaces[0].Addrs[:1] }) // without IPv6
		fixture.p.networkChanged(false)
		if ret {
			fixture.want("one address goes", "", lanClosedAddress, "")
		} else {
			fixture.want("one address goes", lanClosedNetwork, lanClosedAddress, "")
		}

		fixture = newLANTest(t, lanConfig{Return: ret})
		fixture.p.look(true)
		fixture.p.networkChanged(true)
		fixture.want("sleep, same network", "")

		fixture.set(func() { fixture.ifaces[0].Index++ }) // different interface with the same name
		fixture.p.networkChanged(true)
		fixture.want("sleep, other interface", lanClosedAddress)
		fixture.p.networkChanged(false)
		fixture.p.look(false)
		if ret {
			fixture.want("automatic return", "")
		} else {
			fixture.want("later", lanClosedAddress) // the first reason stays
		}
	}
}

// If anything is not known at the start, nothing is opened, and the reason is
// there. A port that is in use is not replaced, and not even one of the two
// proxies is then open.
func TestLANStaysClosed(t *testing.T) {
	for what, tt := range map[string]struct {
		change func(fixture *lanTest)
		why    string
	}{
		"policy":    {func(fixture *lanTest) { fixture.known = errors.New("no file") }, lanClosedPolicy},
		"interface": {func(fixture *lanTest) { fixture.kindErr = lanaddr.ErrNotLocal }, lanClosedInterface},
		"addresses": {func(fixture *lanTest) { fixture.readErr = errors.New("no answer") }, lanClosedUnknown},
		"port":      {func(fixture *lanTest) { fixture.busy = 41002 }, lanClosedPort},
		"elsewhere": {func(fixture *lanTest) { fixture.ifaces = fixture.ifaces[1:] }, lanClosedAddress},
		"control":   {func(fixture *lanTest) {}, ""},
	} {
		fixture := newLANTest(t, lanConfig{})
		fixture.set(func() { tt.change(fixture) })
		fixture.p.look(true)
		fixture.want(what, tt.why)
		c := fixture.dial(lanV4, 41001, "192.168.1.9")
		if (c != nil) != (tt.why == "") {
			t.Errorf("%s: the SOCKS5 port is open: %v", what, c != nil)
		}
		if fixture.changes == 0 {
			t.Errorf("%s: nobody was told", what)
		}
	}

	fixture := newLANTest(t, lanConfig{})
	fixture.p.start(nil) // nothing would say that the network has changed
	fixture.want("without a monitor", lanClosedUnknown)
	fixture = newLANTest(t, lanConfig{})
	fixture.p.start(netmon.NewStatic()) // the control
	fixture.want("with a monitor", "")
}

// What a client of the network may connect to. The controls are the same
// targets with ThisComputer, and the ones that are not this computer.
func TestLANTargets(t *testing.T) {
	own, other := key.NewNode().Public(), key.NewNode().Public()
	ip := netip.MustParseAddr
	for _, allowed := range []bool{false, true} {
		fixture := newLANTest(t, lanConfig{ThisComputer: allowed})
		if err := os.WriteFile(fixture.nodes, []byte("\n"+own.String()+" 0123456789ab\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fixture.closed = []uint16{41003}
		fixture.routes = map[netip.Addr]lanRoute{
			ip("100.64.0.1"): {self: true}, ip("100.100.100.100"): {self: true},
			ip("100.64.0.20"): {node: own, bits: 32}, ip("10.50.0.1"): {node: own, bits: 24},
			ip("100.64.0.30"): {node: other, bits: 32}, ip("1.1.1.1"): {node: own, bits: 0},
		}
		for _, tt := range []struct {
			network, to string
			err         error // without ThisComputer
			allowed     error // with it
		}{
			{"tcp", "127.0.0.1:80", errLANHere, nil},
			{"tcp", "127.8.8.8:80", errLANHere, nil},
			{"tcp", "[::1]:80", errLANHere, nil},
			{"tcp", "[::ffff:127.0.0.1]:80", errLANHere, nil},
			{"tcp", "192.168.1.5:22", errLANHere, nil},
			{"tcp", "[::ffff:192.168.1.5]:22", errLANHere, nil},
			{"tcp", "[fd12::5%en0]:22", errLANHere, nil},
			{"tcp", "192.168.64.1:22", errLANHere, nil},
			{"tcp", "10.8.0.2:22", errLANHere, nil}, // of a VPN
			{"udp", "127.0.0.1:53", errLANHere, nil},
			// These are never opened.
			{"tcp", "0.0.0.0:80", errLANHere, errLANHere},
			{"tcp", "[::]:80", errLANHere, errLANHere},
			{"tcp", "100.64.0.1:80", errLANHere, errLANHere},
			{"tcp", "100.100.100.100:8080", errLANHere, errLANHere},
			{"udp", "224.0.0.251:5353", errLANHere, errLANHere},
			{"udp", "255.255.255.255:9", errLANHere, errLANHere},
			{"udp", "192.168.1.255:9", errLANHere, errLANHere},
			{"tcp", "127.0.0.1:41001", errLANHere, errLANPorts}, // our proxies
			{"tcp", "127.0.0.1:41002", errLANHere, errLANPorts},
			{"tcp", "192.168.1.5:41003", errLANHere, errLANPorts}, // another account's
			{"tcp", "100.64.0.20:80", errLANNode, errLANNode},
			{"tcp", "10.50.0.1:80", errLANNode, errLANNode}, // a subnet behind it
			// And these always are.
			{"tcp", "1.1.1.1:443", nil, nil}, // through its exit node
			{"tcp", "100.64.0.30:80", nil, nil},
			{"tcp", "192.168.1.6:80", nil, nil},
			{"tcp", "8.8.8.8:443", nil, nil},
			{"udp", "8.8.8.8:53", nil, nil},
		} {
			want := tt.err
			if allowed {
				want = tt.allowed
			}
			if err := fixture.p.checkTarget(tt.network, netip.MustParseAddrPort(tt.to)); !errors.Is(err, want) || (want == nil) != (err == nil) {
				t.Errorf("allowed %v: %s %s: %v, not %v", allowed, tt.network, tt.to, err, want)
			}
		}

		// Unknown is refused: a node list that is damaged or missing, the
		// routes, the policy and the addresses.
		peer := netip.MustParseAddrPort("100.64.0.30:80")
		for what, breakIt := range map[string]func() error{
			"damaged": func() error { return os.WriteFile(fixture.nodes, []byte("nodekey:12\n"), 0o600) },
			"missing": func() error { return os.Remove(fixture.nodes) },
		} {
			if err := breakIt(); err != nil {
				t.Fatal(err)
			}
			if fixture.p.checkTarget("tcp", peer) == nil {
				t.Errorf("%s: a peer can be reached", what)
			}
			if err := os.WriteFile(fixture.nodes, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		fixture.set(func() { fixture.known = errors.New("no file") })
		if fixture.p.checkTarget("tcp", netip.MustParseAddrPort("127.0.0.1:80")) == nil {
			t.Error("without the policy, localhost can be reached")
		}
		fixture.set(func() { fixture.readErr = errors.New("no answer") })
		if fixture.p.checkTarget("tcp", netip.MustParseAddrPort("8.8.8.8:80")) == nil {
			t.Error("without the addresses, something can be reached")
		}
		proxyRoute.Store(nil)
		if fixture.p.checkTarget("tcp", netip.MustParseAddrPort("8.8.8.8:80")) == nil {
			t.Error("without the routes, something can be reached")
		}
	}
}

// Both proxies, as they run: a client of the network does not reach this
// computer by any name for it, not even over a connection that was kept for a
// program here. A program here does, while the address is open.
func TestLANProxiesEndToEnd(t *testing.T) {
	const user, pass = "someone", "secret"
	t.Setenv("TS_SOCKS5_USER", user)
	t.Setenv("TS_SOCKS5_PASS", pass)
	var forwarded []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		forwarded = append(forwarded, r.Header.Values("X-Forwarded-For")...)
		mu.Unlock()
		io.WriteString(w, "THIS COMPUTER")
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	for _, allowed := range []bool{false, true} {
		fixture := newLANTest(t, lanConfig{ThisComputer: allowed})
		d := tsdial.NewDialer(netmon.NewStatic())
		d.Logf = func(string, ...any) {}
		httpLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		socksLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		defer httpLn.Close()
		defer socksLn.Close()
		quiet := func(string, ...any) {}
		hs, lanHTTP := newHTTPProxy(quiet, httpLn, d)
		defer hs.Close()
		defer lanHTTP.Close()
		ss := newSOCKSProxy(quiet, socksLn, d)
		go hs.Serve(httpLn)
		go ss.Serve(socksLn)
		fixture.onServed = func(socksLn, httpLn net.Listener) {
			go ss.Serve(socksLn)
			go lanHTTP.Serve(httpLn)
		}
		fixture.p.look(true)
		fixture.want("end to end", "")

		local := func(ln net.Listener) func() net.Conn {
			return func() net.Conn {
				c, err := net.Dial("tcp4", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
		}
		lan := func(port uint16) func() net.Conn {
			return func() net.Conn { return fixture.dial(lanV4, port, "192.168.1.9") }
		}
		hosts := []string{"127.0.0.1", "localhost", "LocalHost.", "[::ffff:127.0.0.1]"}
		for _, host := range hosts {
			target := fmt.Sprintf("%s:%d", host, port)
			for _, tt := range []struct {
				name  string
				proxy func(dial func() net.Conn, target, pass string) string
				here  func() net.Conn
				there func() net.Conn
			}{
				{"HTTP", lanViaHTTP, local(httpLn), lan(41002)},
				{"CONNECT", lanViaConnect, local(httpLn), lan(41002)},
				{"SOCKS5", lanViaSOCKS, local(socksLn), lan(41001)},
			} {
				// First here, so that HTTP has a kept connection to it.
				if got := tt.proxy(tt.here, target, pass); !strings.Contains(got, "THIS COMPUTER") {
					t.Errorf("allowed %v, %s %s: a program here got %q", allowed, tt.name, target, got)
				}
				got := tt.proxy(tt.there, target, pass)
				if strings.Contains(got, "THIS COMPUTER") != allowed {
					t.Errorf("allowed %v, %s %s: a device of the network got %q", allowed, tt.name, target, got)
				}
				if got := tt.proxy(tt.there, target, "wrong"); strings.Contains(got, "THIS COMPUTER") || got == "" {
					t.Errorf("%s %s: with a wrong password it got %q", tt.name, target, got)
				}
			}
		}
		mu.Lock()
		if slices.Contains(forwarded, "192.168.1.9") {
			t.Error("a site learned the address of the client in its network")
		}
		if !slices.Contains(forwarded, "127.0.0.1") {
			t.Errorf("the control: programs here are as before, %q", forwarded)
		}
		mu.Unlock()

		fixture.p.closeAll(lanProblem{lanClosedSleep, errors.New("asleep")})
		if fixture.dial(lanV4, 41001, "192.168.1.9") != nil || fixture.dial(lanV4, 41002, "192.168.1.9") != nil {
			t.Error("closed, and a port is still open")
		}
		if got := lanViaHTTP(local(httpLn), fmt.Sprintf("127.0.0.1:%d", port), pass); !strings.Contains(got, "THIS COMPUTER") {
			t.Errorf("closed to the network, and a program here got %q", got)
		}
	}
}

const lanWait = 10 * time.Second

func lanViaHTTP(dial func() net.Conn, target, pass string) string {
	tr := &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: "proxy", User: url.UserPassword("someone", pass)}),
		DialContext:       func(context.Context, string, string) (net.Conn, error) { return dial(), nil },
		DisableKeepAlives: true,
	}
	res, err := (&http.Client{Transport: tr, Timeout: lanWait}).Get("http://" + target + "/")
	if err != nil {
		return err.Error()
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.Status + " " + string(b)
}

func lanViaConnect(dial func() net.Conn, target, pass string) string {
	c := dial()
	defer c.Close()
	c.SetDeadline(time.Now().Add(lanWait))
	req := &http.Request{Method: "CONNECT", URL: &url.URL{Opaque: target}, Host: target, Header: http.Header{}}
	req.SetBasicAuth("someone", pass)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target, req.Header.Get("Authorization"))
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, req)
	if err != nil {
		return err.Error()
	}
	if res.StatusCode != http.StatusOK {
		return res.Status
	}
	return lanGet(c, br)
}

func lanViaSOCKS(dial func() net.Conn, target, pass string) string {
	c := dial()
	defer c.Close()
	c.SetDeadline(time.Now().Add(lanWait))
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return err.Error()
	}
	p, err := net.LookupPort("tcp", port)
	if err != nil {
		return err.Error()
	}
	auth := append([]byte{5, 1, 2, 1, 7}, "someone"...)
	auth = append(append(auth, byte(len(pass))), pass...)
	c.Write(auth)
	br := bufio.NewReader(c)
	b := make([]byte, 4)
	if _, err := io.ReadFull(br, b); err != nil {
		return err.Error()
	}
	if b[3] != 0 {
		return "wrong password"
	}
	// As a name, whatever it is, so that it must be resolved.
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	c.Write(append(req, byte(p>>8), byte(p)))
	if _, err := io.ReadFull(br, b); err != nil {
		return err.Error()
	}
	if b[1] != 0 {
		return fmt.Sprintf("SOCKS5 error %d", b[1])
	}
	rest := 4 + 2
	if b[3] == 4 {
		rest = 16 + 2
	}
	if _, err := io.CopyN(io.Discard, br, int64(rest)); err != nil {
		return err.Error()
	}
	return lanGet(c, br)
}

func lanGet(c net.Conn, br *bufio.Reader) string {
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	b, _ := io.ReadAll(br)
	return string(b)
}

// Only the address's own clients get a UDP port, and only while it is open.
func TestLANUDPListen(t *testing.T) {
	fixture := newLANTest(t, lanConfig{})
	from := func(local string) net.Conn {
		return &lanTestConn{nil, netip.MustParseAddrPort(local), netip.MustParseAddrPort("192.168.1.9:50000")}
	}
	fixture.p.look(true)
	if pc, err := proxyUDPListen(from("192.168.1.5:41001")); err != nil {
		t.Errorf("open: %v", err)
	} else {
		pc.Close()
	}
	if _, err := proxyUDPListen(from("192.168.64.1:41001")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("another address: %v", err)
	}
	fixture.set(func() { fixture.ifaces = fixture.ifaces[1:] }) // lanV4 is gone after sleep
	fixture.p.networkChanged(true)
	if _, err := proxyUDPListen(from("192.168.1.5:41001")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("closed: %v", err)
	}
	if want := []string{"en0 192.168.1.5"}; !slices.Equal(fixture.udp, want) {
		t.Errorf("ports were opened at %q, not %q", fixture.udp, want)
	}
	pc, err := proxyUDPListen(fakeConn{addr: "127.0.0.1:2"}) // a program here
	if err != nil {
		t.Fatal(err)
	}
	if !addrIsLoopback(pc.LocalAddr()) {
		t.Errorf("a program here got %v", pc.LocalAddr())
	}
	pc.Close()
}

// guardLoopback makes netstack itself ask that. 127.0.0.1 stands for the
// addresses of this computer here: it is one on every computer, and netstack
// does not pass it on to localhost. With a TUN nothing is asked.
func TestGuardLoopbackGuardsHost(t *testing.T) {
	ht := health.NewTracker(eventbustest.NewBus(t))
	ht.SetIPNState("Running", true)
	file := filepath.Join(t.TempDir(), "policy")
	if err := os.WriteFile(file, []byte("mode default\nclose tcp 41001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TS_TAILNET_REACH_FILE", file)
	clear := func() {
		proxyTailnetReach.Store(nil)
		proxyPeerBehind.Store(nil)
		proxyOwnAddr.Store(nil)
		proxyUDPOpen.Store(nil)
		proxyPolicyKnown.Store(nil)
		proxyClosed.Store(nil)
		proxyRoute.Store(nil)
		proxyHealth.Store(nil)
	}
	t.Cleanup(clear)
	quiet := func(string, ...any) {}
	src := netip.MustParseAddrPort("100.64.0.9:1234")
	for _, netstackOnly := range []bool{true, false} {
		clear()
		ns, err := netstack.Create(quiet, new(tstun.Wrapper), struct{ wgengine.Engine }{}, new(magicsock.Conn),
			new(tsdial.Dialer), nil, new(proxymap.Mapper)) // opens nothing
		if err != nil {
			t.Fatal(err)
		}
		ns.ProcessLocalIPs = netstackOnly
		guardLoopback(quiet, ns, ht)
		for dst, want := range map[string]bool{
			"127.0.0.1:41001": netstackOnly,
			"127.0.0.1:41002": false,
			"192.0.2.1:41001": false,
		} {
			if h, refused := ns.GetTCPHandlerForFlow(src, netip.MustParseAddrPort(dst)); h != nil || refused != want {
				t.Errorf("netstack only: %v, TCP to %s: refused = %v", netstackOnly, dst, refused)
			}
		}
		if known := proxyPolicyKnown.Load() != nil && proxyClosed.Load() != nil && proxyRoute.Load() != nil &&
			proxyHealth.Load() == ht; known != netstackOnly {
			t.Errorf("netstack only: %v, but the proxies can ask: %v", netstackOnly, known)
		}
		ns.Close()
	}
}

// The daemons of all accounts refuse what they would pass on to the ports of
// TailSocks at any address of this computer. Other ports and hosts stay.
func TestLANRefusesHost(t *testing.T) {
	ht := health.NewTracker(eventbustest.NewBus(t))
	ht.SetIPNState("Running", true)
	file := filepath.Join(t.TempDir(), "policy")
	relays := filepath.Join(t.TempDir(), "one.")
	if err := os.WriteFile(relays+"41009", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() ([]lanaddr.Interface, error) {
		return []lanaddr.Interface{lanIface("en0", 4, "192.168.1.5/24", "fd12::5/64")}, nil
	}
	for _, mode := range []string{"default", "strict"} {
		if err := os.WriteFile(file, []byte("mode "+mode+"\nclose tcp 41001\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		a := newDesktopReach(func(string, ...any) {}, file, &udpRelays{prefix: relays}, ht)
		for _, tt := range []struct {
			proto ipproto.Proto
			dst   string
			want  bool
		}{
			{ipproto.TCP, "192.168.1.5:41001", true},
			{ipproto.TCP, "[fd12::5]:41001", true},
			{ipproto.UDP, "192.168.1.5:41009", true},
			{ipproto.TCP, "192.168.1.5:22", false},
			{ipproto.UDP, "192.168.1.5:41001", false},
			{ipproto.TCP, "192.168.1.6:41001", false},
			{ipproto.TCP, "8.8.8.8:41001", false},
		} {
			if got := a.refusesHost(tt.proto, netip.MustParseAddrPort(tt.dst), read); got != tt.want {
				t.Errorf("%s: %v %s: refused = %v", mode, tt.proto, tt.dst, got)
			}
		}
		if !a.refusesHost(ipproto.TCP, netip.MustParseAddrPort("192.168.1.6:41001"),
			func() ([]lanaddr.Interface, error) { return nil, errors.New("no answer") }) {
			t.Error("without the addresses it is not refused")
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		a.expire()
		if !a.refusesHost(ipproto.TCP, netip.MustParseAddrPort("192.168.1.5:22"), read) {
			t.Error("without the policy it is not refused")
		}
		if a.refusesHost(ipproto.TCP, netip.MustParseAddrPort("192.168.1.6:22"), read) {
			t.Error("without the policy another computer is refused")
		}
	}
}
