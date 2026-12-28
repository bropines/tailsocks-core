// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/socks5"
	"tailscale.com/net/tsdial"
)

// peersTest is the proxies as mkProxyStartFunc sets them up, and what netstack
// and the app's policy would tell them.
type peersTest struct {
	t           *testing.T
	open        atomic.Bool // the policy lets peers through
	udpUnsafe   atomic.Bool // "proxy-udp open"
	http, socks net.Listener
	localHTTP   string // a server on this device's localhost, and its requests
	hits        atomic.Int32
	localUDP    *net.UDPConn

	mu    sync.Mutex
	peers map[string]netip.Addr // by protocol and address
	logs  []string
}

var testPeer = netip.MustParseAddr("100.64.0.7")

func newPeersTest(t *testing.T) *peersTest { return newPeersTestPoll(t, 20*time.Millisecond) }

// newPeersTestPoll is newPeersTest with the policy read every poll while peers
// use the proxies.
func newPeersTestPoll(t *testing.T, poll time.Duration) *peersTest {
	p := &peersTest{t: t, peers: map[string]netip.Addr{}}
	p.open.Store(true)
	reach := func(uint16) bool { return p.open.Load() }
	behind := func(proto string, ap netip.AddrPort) (netip.Addr, bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		peer, ok := p.peers[proto+" "+ap.String()]
		return peer, ok
	}
	udpOpen := func() bool { return p.udpUnsafe.Load() }
	own := func(peer netip.Addr) netip.Addr { return netip.MustParseAddr("100.64.0.1") }
	proxyTailnetReach.Store(&reach)
	proxyPeerBehind.Store(&behind)
	proxyUDPOpen.Store(&udpOpen)
	proxyOwnAddr.Store(&own)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		io.WriteString(w, "LOCALHOST")
	}))
	p.localHTTP = srv.Listener.Addr().String()
	p.localUDP, _ = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})

	dial := new(net.Dialer).DialContext
	p.http, _ = net.Listen("tcp4", "127.0.0.1:0")
	p.socks, _ = net.Listen("tcp4", "127.0.0.1:0")
	httpPeers, socksPeers := newProxyPeers(p.logf, p.http), newProxyPeers(p.logf, p.socks)
	httpPeers.poll, socksPeers.poll = poll, poll
	hs := &http.Server{
		Handler: httpPeers.handler(httpProxyHandler(guardProxyDial(p.http, dial),
			newProxyTransports(p.http, new(tsdial.Dialer), dial))),
		ConnContext: httpConnContext,
	}
	go hs.Serve(p.http)
	go (&socks5.Server{
		Logf:        p.logf,
		Dialer:      guardProxyDial(p.socks, dial),
		UDPSender:   proxyUDPSender,
		UDPContext:  proxyUDPContext,
		UDPBindAddr: proxyUDPBindAddr,
		Admit:       socksPeers.admit,
	}).Serve(p.socks)
	t.Cleanup(func() {
		hs.Close()
		p.socks.Close()
		srv.CloseClientConnections()
		srv.Close()
		p.localUDP.Close()
		proxyTailnetReach.Store(nil)
		proxyPeerBehind.Store(nil)
		proxyUDPOpen.Store(nil)
		proxyOwnAddr.Store(nil)
	})
	return p
}

func (p *peersTest) logf(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logs = append(p.logs, fmt.Sprintf(format, args...))
}

func (p *peersTest) register(proto string, a net.Addr, peer netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if key := proto + " " + a.String(); peer.IsValid() {
		p.peers[key] = peer
	} else {
		delete(p.peers, key)
	}
}

// dial connects to ln as peer, or as a local app.
func (p *peersTest) dial(ln net.Listener, peer netip.Addr) (net.Conn, *bufio.Reader) {
	p.t.Helper()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if peer.IsValid() {
		p.register("tcp", c.LocalAddr(), peer)
	}
	return c, bufio.NewReader(c)
}

func (p *peersTest) request(c net.Conn) {
	fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", p.localHTTP, p.localHTTP)
}

// status is that of the next answer, or 0.
func status(br *bufio.Reader) int {
	r, err := http.ReadResponse(br, nil)
	if err != nil {
		return 0
	}
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	return r.StatusCode
}

// socksGreet signs in, and reports whether the server let it.
func socksGreet(c net.Conn, br *bufio.Reader) bool {
	c.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	_, err := io.ReadFull(br, b)
	return err == nil && b[1] == 0
}

// socksRequest asks for command at addr and returns the reply, or 255, and the
// address in it.
func socksRequest(c net.Conn, br *bufio.Reader, command byte, addr netip.AddrPort) (byte, *net.UDPAddr) {
	req := append([]byte{5, command, 0, 1}, addr.Addr().AsSlice()...)
	c.Write(append(req, byte(addr.Port()>>8), byte(addr.Port())))
	r := make([]byte, 10)
	if _, err := io.ReadFull(br, r); err != nil {
		return 255, nil
	}
	return r[1], &net.UDPAddr{IP: net.IP(r[4:8]), Port: int(r[8])<<8 | int(r[9])}
}

func ended(c net.Conn, br *bufio.Reader) bool {
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := br.ReadByte()
	ne, ok := err.(net.Error)
	return err != nil && !(ok && ne.Timeout())
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 150 {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("%s: not so", what)
}

// A kept HTTP connection of a peer is refused once the proxy is closed to the
// tailnet, and never gets to localhost. A local app's goes on working.
func TestPeersHTTPAfterClosing(t *testing.T) {
	p := newPeersTest(t)
	c, br := p.dial(p.http, testPeer)
	p.request(c)
	if got := status(br); got != http.StatusBadGateway {
		t.Errorf("open: status %d, want %d", got, http.StatusBadGateway)
	}
	p.open.Store(false)
	p.request(c)
	if got := status(br); got != http.StatusForbidden {
		t.Errorf("closed: status %d, want %d", got, http.StatusForbidden)
	}
	if !ended(c, br) {
		t.Error("closed: the connection is still there")
	}
	if n := p.hits.Load(); n != 0 {
		t.Errorf("localhost got %d requests", n)
	}

	c, br = p.dial(p.http, netip.Addr{})
	for range 2 {
		p.request(c)
		if got := status(br); got != http.StatusOK {
			t.Errorf("a local app: status %d", got)
		}
	}
}

// What the proxy keeps of a local app's connection to localhost is not used
// for a peer.
func TestPeersHTTPKeptConnections(t *testing.T) {
	p := newPeersTest(t)
	p.open.Store(false)
	c, br := p.dial(p.http, netip.Addr{})
	p.request(c)
	if got := status(br); got != http.StatusOK {
		t.Fatalf("a local app: status %d", got)
	}
	p.open.Store(true)
	c, br = p.dial(p.http, testPeer)
	p.request(c)
	if got := status(br); got != http.StatusBadGateway || p.hits.Load() != 1 {
		t.Errorf("a peer: status %d, %d requests got to localhost; want %d and 1", got, p.hits.Load(), http.StatusBadGateway)
	}
}

// A peer stays one for its whole connection, although netstack has forgotten
// it by the time that the proxy reads what it sent.
func TestPeersHTTPForgotten(t *testing.T) {
	p := newPeersTest(t)
	c, br := p.dial(p.http, testPeer)
	p.request(c)
	status(br)
	p.register("tcp", c.LocalAddr(), netip.Addr{})
	p.open.Store(false)
	p.request(c)
	if got := status(br); got != http.StatusForbidden || p.hits.Load() != 0 {
		t.Errorf("status %d, %d requests got to localhost; want %d and 0", got, p.hits.Load(), http.StatusForbidden)
	}
}

// A SOCKS5 client that had signed in before the proxy was closed gets nowhere,
// and one that comes after is refused.
func TestPeersSOCKS5AfterClosing(t *testing.T) {
	local := func(p *peersTest) netip.AddrPort { return netip.MustParseAddrPort(p.localHTTP) }
	t.Run("at_once", func(t *testing.T) {
		p := newPeersTestPoll(t, time.Hour) // as if within the second before it is read
		c, br := p.dial(p.socks, testPeer)
		if !socksGreet(c, br) {
			t.Fatal("open: refused")
		}
		p.register("tcp", c.LocalAddr(), netip.Addr{}) // forgotten as well
		p.open.Store(false)
		if got, _ := socksRequest(c, br, 1, local(p)); got == 0 || got == 255 {
			t.Errorf("reply %d, want a refusal", got)
		}
		c, br = p.dial(p.socks, testPeer)
		if socksGreet(c, br) {
			t.Error("closed: a new one was let in")
		}
	})
	t.Run("later", func(t *testing.T) {
		p := newPeersTest(t)
		c, br := p.dial(p.socks, testPeer)
		socksGreet(c, br)
		p.open.Store(false)
		if !ended(c, br) {
			t.Error("the connection is still there")
		}
	})
	t.Run("a_local_app", func(t *testing.T) {
		p := newPeersTest(t)
		p.open.Store(false)
		c, br := p.dial(p.socks, netip.Addr{})
		if !socksGreet(c, br) {
			t.Fatal("refused")
		}
		if got, _ := socksRequest(c, br, 1, local(p)); got != 0 {
			t.Errorf("reply %d, want 0", got)
		}
	})
}

// Tunnels of peers end when the proxy is closed to the tailnet, those of local
// apps do not, and nothing is left running.
func TestPeersTunnelsEnd(t *testing.T) {
	p := newPeersTest(t)
	// Not on loopback, so that a peer may be connected to it.
	far, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Skip(err)
	}
	defer far.Close()
	go func() {
		for {
			c, err := far.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	ip := ownLANAddr(t)
	target := netip.AddrPortFrom(ip, far.Addr().(*net.TCPAddr).AddrPort().Port())

	type tunnel struct {
		name string
		c    net.Conn
		br   *bufio.Reader
		peer bool
	}
	var tunnels []tunnel
	for _, peer := range []netip.Addr{testPeer, {}} {
		c, br := p.dial(p.http, peer)
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if line, _ := br.ReadString('\n'); !strings.Contains(line, "200") {
			t.Fatalf("CONNECT: %q", line)
		}
		br.ReadString('\n')
		tunnels = append(tunnels, tunnel{"CONNECT", c, br, peer.IsValid()})
		c, br = p.dial(p.socks, peer)
		socksGreet(c, br)
		if got, _ := socksRequest(c, br, 1, target); got != 0 {
			t.Fatalf("SOCKS5: reply %d", got)
		}
		tunnels = append(tunnels, tunnel{"SOCKS5", c, br, peer.IsValid()})
	}
	echo := func(tn tunnel) bool {
		tn.c.SetDeadline(time.Now().Add(3 * time.Second))
		tn.c.Write([]byte("x"))
		b, err := tn.br.ReadByte()
		return err == nil && b == 'x'
	}
	time.Sleep(100 * time.Millisecond)
	for _, tn := range tunnels {
		if !echo(tn) {
			t.Errorf("open: %s (peer: %v) does not work", tn.name, tn.peer)
		}
	}
	p.open.Store(false)
	for _, tn := range tunnels {
		if tn.peer && !ended(tn.c, tn.br) {
			t.Errorf("closed: the peer's %s tunnel is still there", tn.name)
		}
	}
	for _, tn := range tunnels {
		if !tn.peer && !echo(tn) {
			t.Errorf("closed: the local app's %s tunnel does not work", tn.name)
		}
	}
	eventually(t, "both proxies log what they ended", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return strings.Count(strings.Join(p.logs, "\n"), "ended 1 connection(s)") == 2
	})
}

func ownLANAddr(t *testing.T) netip.Addr {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, _ := netip.AddrFromSlice(n.IP); ip.Unmap().Is4() && !ip.Unmap().IsLoopback() && !ip.Unmap().IsLinkLocalUnicast() {
				return ip.Unmap()
			}
		}
	}
	t.Skip("no address but loopback here")
	return netip.Addr{}
}

// The policy is read only while peers use the proxy.
func TestPeersNothingRunsWithoutThem(t *testing.T) {
	var asked atomic.Int32
	reach := func(uint16) bool { asked.Add(1); return true }
	behind := func(proto string, ap netip.AddrPort) (netip.Addr, bool) { return testPeer, ap.Port() == 1 }
	proxyTailnetReach.Store(&reach)
	proxyPeerBehind.Store(&behind)
	defer func() {
		proxyTailnetReach.Store(nil)
		proxyPeerBehind.Store(nil)
	}()

	p := newProxyPeers(t.Logf, fakeListener{addr: "127.0.0.1:48115"})
	p.poll = 5 * time.Millisecond
	enter := func(addr string) func() {
		_, release, err := p.enter(context.Background(), newProxyClient(fakeConn{addr: addr}))
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	release := enter("127.0.0.1:2") // a local app
	time.Sleep(50 * time.Millisecond)
	if n := asked.Load(); n != 0 {
		t.Errorf("a local app: the policy was read %d times", n)
	}
	release()
	for range 2 { // and again after it has ended
		release = enter("127.0.0.1:1")
		before := asked.Load()
		eventually(t, "the policy is read for a peer", func() bool { return asked.Load() > before })
		release()
		eventually(t, "the watch ends", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return !p.watching })
		before = asked.Load()
		time.Sleep(50 * time.Millisecond)
		if n := asked.Load() - before; n != 0 {
			t.Errorf("read %d more times", n)
		}
	}
}

type fakeConn struct {
	net.Conn
	addr string
}

func (c fakeConn) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:48115"))
}

func (c fakeConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.addr))
}

// A peer's UDP association does not get to localhost, open or closed, and ends
// when the proxy is closed. It is told this node's Tailscale address.
func TestPeersUDP(t *testing.T) {
	arrives := func(p *peersTest, text string) bool {
		p.localUDP.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		b := make([]byte, 64)
		n, _, err := p.localUDP.ReadFrom(b)
		return err == nil && string(b[:n]) == text
	}
	send := func(p *peersTest, relay *net.UDPAddr, peer netip.Addr) func(text string) {
		u, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relay.Port})
		if err != nil {
			p.t.Fatal(err)
		}
		p.t.Cleanup(func() { u.Close() })
		if peer.IsValid() {
			p.register("udp", u.LocalAddr(), peer)
		}
		port := p.localUDP.LocalAddr().(*net.UDPAddr).Port
		return func(text string) {
			u.Write(append([]byte{0, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}, text...))
		}
	}
	any4 := netip.MustParseAddrPort("0.0.0.0:0")
	associate := func(p *peersTest, peer netip.Addr) (net.Conn, *bufio.Reader, *net.UDPAddr) {
		c, br := p.dial(p.socks, peer)
		socksGreet(c, br)
		reply, relay := socksRequest(c, br, 3, any4)
		if reply != 0 {
			p.t.Fatalf("associate: reply %d", reply)
		}
		return c, br, relay
	}

	t.Run("a_peer", func(t *testing.T) {
		p := newPeersTestPoll(t, time.Hour)
		_, _, relay := associate(p, testPeer)
		if got := relay.IP.String(); got != "100.64.0.1" {
			t.Errorf("told to send to %s, want this node's 100.64.0.1", got)
		}
		ask := send(p, relay, testPeer)
		ask("open")
		if arrives(p, "open") {
			t.Error("open: got to localhost")
		}
		p.open.Store(false)
		ask("closed")
		if arrives(p, "closed") {
			t.Error("closed: got to localhost")
		}
	})
	t.Run("a_peer_s_association_ends", func(t *testing.T) {
		p := newPeersTest(t)
		c, br, _ := associate(p, testPeer)
		p.open.Store(false)
		if !ended(c, br) {
			t.Error("still there")
		}
	})
	t.Run("a_local_app", func(t *testing.T) {
		p := newPeersTest(t)
		p.open.Store(false)
		_, _, relay := associate(p, netip.Addr{})
		if got := relay.IP.String(); got != "127.0.0.1" {
			t.Errorf("told to send to %s, want 127.0.0.1", got)
		}
		send(p, relay, netip.Addr{})("local")
		if !arrives(p, "local") {
			t.Error("did not get to localhost")
		}
	})
	t.Run("a_peer_with_the_check_off", func(t *testing.T) {
		p := newPeersTest(t)
		p.open.Store(false)
		p.udpUnsafe.Store(true)
		_, _, relay := associate(p, netip.Addr{})
		send(p, relay, testPeer)("unsafe")
		if arrives(p, "unsafe") {
			t.Error("got to localhost")
		}
	})
}
