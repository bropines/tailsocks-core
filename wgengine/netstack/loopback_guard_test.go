// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

// TailSocks: GuardLoopback — what a tailnet flow may reach on localhost.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"tailscale.com/ipn"
	"tailscale.com/net/netx"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/netmap"
	"tailscale.com/types/nettype"
	"tailscale.com/wgengine/filter"
)

// The app's listeners, as they are by default, and another app's server.
const (
	guardSOCKS5   = 48115 // SOCKS5, without a password unless one is set
	guardRemote   = 28115 // remote management, while its switch is on
	guardDrive    = 33445 // the Taildrive proxy
	guardDNSProxy = 1053  // the DNS proxy, UDP
	guardADB      = 5555  // adb over the network: not the app's
)

var (
	guardPeer   = netip.MustParseAddr("100.101.102.103")
	guardSelf4  = netip.MustParseAddr("100.101.102.104")
	guardSelf6  = netip.MustParseAddr("fd7a:115c:a1e0:ab12:4843:cd96:6265:6668")
	guardOther  = netip.MustParseAddr("100.99.99.99") // a Tailscale IP, not this node's
	guardSubnet = netip.MustParseAddr("192.0.2.1")    // behind an advertised route
	guardWeb    = netip.MustParseAddr("203.0.113.5")  // past this node as an exit node
)

// guardAllow stands in for the daemon's policy (cmd/tailscaled/android_loopback.go):
// the remote-management port while remote management is on, and then either
// every port but the ones listed — the app's own listeners the person did not
// open (default mode) — or only the ones listed, those the person opened
// (strict mode).
type guardAllow struct {
	remote atomic.Bool
	asked  atomic.Int32

	mu     sync.Mutex
	strict bool
	listed map[ipproto.Proto]map[uint16]bool // default: closed; strict: open
}

// appDefault is default mode as the app writes it on a fresh install: its
// SOCKS5, DNS and Taildrive proxies closed, everything else served.
func appDefault() *guardAllow {
	a := new(guardAllow)
	a.list(ipproto.TCP, guardSOCKS5)
	a.list(ipproto.TCP, guardDrive)
	a.list(ipproto.UDP, guardDNSProxy)
	return a
}

// strictMode is strict mode with nothing opened.
func strictMode() *guardAllow { return &guardAllow{strict: true} }

func (a *guardAllow) allow(proto ipproto.Proto, port uint16) bool {
	a.asked.Add(1)
	if proto == ipproto.TCP && port == guardRemote {
		return a.remote.Load()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.listed[proto][port] == a.strict
}

func (a *guardAllow) list(proto ipproto.Proto, port uint16) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.listed == nil {
		a.listed = map[ipproto.Proto]map[uint16]bool{}
	}
	if a.listed[proto] == nil {
		a.listed[proto] = map[uint16]bool{}
	}
	a.listed[proto][port] = true
}

func (a *guardAllow) unlist(proto ipproto.Proto, port uint16) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.listed[proto], port)
}

// openPort opens a port the way the app does in either mode: off the closed
// list in default mode, onto the open list in strict.
func (a *guardAllow) openPort(proto ipproto.Proto, port uint16) {
	if a.strict {
		a.list(proto, port)
	} else {
		a.unlist(proto, port)
	}
}

func selfNetmap() *netmap.NetworkMap {
	return &netmap.NetworkMap{SelfNode: (&tailcfg.Node{Addresses: []netip.Prefix{
		netip.PrefixFrom(guardSelf4, 32),
		netip.PrefixFrom(guardSelf6, 128),
	}}).View()}
}

func TestGuardLoopbackDecides(t *testing.T) {
	via := mustVia99(t, "10.1.2.3")
	tests := []struct {
		name  string
		proto ipproto.Proto
		dst   netip.AddrPort
		// Refused in default mode (the app's own listeners closed) and in
		// strict mode (nothing opened).
		refuseDefault, refuseStrict bool
	}{
		{"socks5", ipproto.TCP, netip.AddrPortFrom(guardSelf4, guardSOCKS5), true, true},
		{"socks5-ipv6", ipproto.TCP, netip.AddrPortFrom(guardSelf6, guardSOCKS5), true, true},
		{"taildrive-proxy", ipproto.TCP, netip.AddrPortFrom(guardSelf4, guardDrive), true, true},
		{"remote-management", ipproto.TCP, netip.AddrPortFrom(guardSelf4, guardRemote), false, false},
		{"remote-management-ipv6", ipproto.TCP, netip.AddrPortFrom(guardSelf6, guardRemote), false, false},
		{"dns-proxy", ipproto.UDP, netip.AddrPortFrom(guardSelf4, guardDNSProxy), true, true},
		// Another app's server: served as upstream serves it, unless strict.
		{"adb", ipproto.TCP, netip.AddrPortFrom(guardSelf4, guardADB), false, true},
		{"adb-ipv6", ipproto.TCP, netip.AddrPortFrom(guardSelf6, guardADB), false, true},
		{"udp-another-app", ipproto.UDP, netip.AddrPortFrom(guardSelf4, 21027), false, true},
		// Remote management is TCP; the same number in UDP is not it.
		{"udp-remote-port", ipproto.UDP, netip.AddrPortFrom(guardSelf4, guardRemote), false, true},
		// Upstream forwards TCP to any Tailscale IP to localhost, not only to
		// the node's own: an exit node's or a subnet router's peer could ask.
		// Never this device's to open, in either mode.
		{"another-nodes-address", ipproto.TCP, netip.AddrPortFrom(guardOther, guardRemote), true, true},
		{"another-nodes-address-adb", ipproto.TCP, netip.AddrPortFrom(guardOther, guardADB), true, true},
		// What the default path does not send to localhost is not the guard's.
		{"subnet-route", ipproto.TCP, netip.AddrPortFrom(guardSubnet, guardSOCKS5), false, false},
		{"exit-node", ipproto.TCP, netip.AddrPortFrom(guardWeb, 443), false, false},
		{"4via6", ipproto.TCP, netip.AddrPortFrom(via, 80), false, false},
		{"service-ip", ipproto.TCP, netip.AddrPortFrom(tsaddr.TailscaleServiceIP(), 8080), false, false},
		{"service-ip-v6", ipproto.TCP, netip.AddrPortFrom(tsaddr.TailscaleServiceIPv6(), 53), false, false},
		{"udp-subnet-route", ipproto.UDP, netip.AddrPortFrom(guardSubnet, guardDNSProxy), false, false},
		// forwardUDP dials another Tailscale IP as it is, not on localhost.
		{"udp-another-nodes-address", ipproto.UDP, netip.AddrPortFrom(guardOther, guardDNSProxy), false, false},
		{"udp-service-ip", ipproto.UDP, netip.AddrPortFrom(tsaddr.TailscaleServiceIP(), 53), false, false},
	}
	src := netip.AddrPortFrom(guardPeer, 1234)
	refused := func(t *testing.T, impl *Impl, proto ipproto.Proto, dst netip.AddrPort) bool {
		t.Helper()
		if proto == ipproto.UDP {
			h, intercept := impl.GetUDPHandlerForFlow(src, dst)
			if h != nil {
				t.Error("the guard handed out a handler; it only refuses")
			}
			return intercept
		}
		h, intercept := impl.GetTCPHandlerForFlow(src, dst)
		if h != nil {
			t.Error("the guard handed out a handler; it only refuses")
		}
		return intercept
	}

	for _, mode := range []string{"default", "strict"} {
		t.Run(mode, func(t *testing.T) {
			a := appDefault()
			if mode == "strict" {
				a = strictMode()
			}
			a.remote.Store(true)
			impl := makeNetstack(t, func(impl *Impl) {
				impl.GuardLoopback(a.allow)
			})
			impl.UpdateNetstackIPs(selfNetmap())
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					want := tt.refuseDefault
					if mode == "strict" {
						want = tt.refuseStrict
					}
					if got := refused(t, impl, tt.proto, tt.dst); got != want {
						t.Errorf("%v %v: refused = %v, want %v", tt.proto, tt.dst, got, want)
					}
				})
			}

			// The switch is asked for every flow: off, the port closes at once.
			a.remote.Store(false)
			if !refused(t, impl, ipproto.TCP, netip.AddrPortFrom(guardSelf4, guardRemote)) {
				t.Error("remote management switched off, and its port is still open")
			}
			// What the person opened opens, in its own protocol only.
			a.openPort(ipproto.TCP, guardSOCKS5)
			if refused(t, impl, ipproto.TCP, netip.AddrPortFrom(guardSelf4, guardSOCKS5)) {
				t.Error("SOCKS5 opened to the tailnet, and it is still refused")
			}
			if mode == "strict" && !refused(t, impl, ipproto.UDP, netip.AddrPortFrom(guardSelf4, guardSOCKS5)) {
				t.Error("opening SOCKS5's TCP port opened its UDP port too")
			}
			// In strict mode another app's port is the person's to list.
			a.openPort(ipproto.TCP, guardADB)
			if refused(t, impl, ipproto.TCP, netip.AddrPortFrom(guardSelf4, guardADB)) {
				t.Error("adb opened to the tailnet, and it is still refused")
			}
		})
	}
}

// Without an allow list nothing of the node reaches localhost.
func TestGuardLoopbackNilAllowsNothing(t *testing.T) {
	impl := makeNetstack(t, func(impl *Impl) { impl.GuardLoopback(nil) })
	impl.UpdateNetstackIPs(selfNetmap())
	src := netip.AddrPortFrom(guardPeer, 1234)
	if _, refused := impl.GetTCPHandlerForFlow(src, netip.AddrPortFrom(guardSelf4, guardRemote)); !refused {
		t.Error("TCP reached localhost with no allow list")
	}
	if _, refused := impl.GetUDPHandlerForFlow(src, netip.AddrPortFrom(guardSelf4, guardDNSProxy)); !refused {
		t.Error("UDP reached localhost with no allow list")
	}
}

// A hook set before the guard keeps the first word; what it lets pass, the
// guard decides.
func TestGuardLoopbackKeepsAnEarlierHook(t *testing.T) {
	const theirs = 7000
	tcpHandler := func(net.Conn) {}
	udpHandler := func(nettype.ConnPacketConn) {}
	impl := makeNetstack(t, func(impl *Impl) {
		impl.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (func(net.Conn), bool) {
			return tcpHandler, dst.Port() == theirs
		}
		impl.GetUDPHandlerForFlow = func(src, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
			return udpHandler, dst.Port() == theirs
		}
		impl.GuardLoopback(nil)
	})
	impl.UpdateNetstackIPs(selfNetmap())
	src := netip.AddrPortFrom(guardPeer, 1234)
	if h, intercept := impl.GetTCPHandlerForFlow(src, netip.AddrPortFrom(guardSelf4, theirs)); h == nil || !intercept {
		t.Error("TCP: the earlier hook lost its flow")
	}
	if h, intercept := impl.GetUDPHandlerForFlow(src, netip.AddrPortFrom(guardSelf4, theirs)); h == nil || !intercept {
		t.Error("UDP: the earlier hook lost its flow")
	}
	if h, intercept := impl.GetTCPHandlerForFlow(src, netip.AddrPortFrom(guardSelf4, guardSOCKS5)); h != nil || !intercept {
		t.Error("TCP: what the earlier hook let pass was not refused")
	}
}

// recordingDialer stands in for forwardTCP's dial: it reports the address and
// then hangs until the test ends, so acceptTCP stays where it is.
func recordingDialer(tb testing.TB) (netx.DialFunc, chan string) {
	done := make(chan struct{})
	tb.Cleanup(func() { close(done) })
	dialed := make(chan string, 8)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		select {
		case dialed <- address:
		default:
		}
		select {
		case <-ctx.Done():
		case <-done:
		}
		return nil, context.Canceled
	}, dialed
}

// guardedNetstack is netstack as cmd/tailscaled sets it up in userspace
// networking, with the guard and this node's addresses; its LocalBackend
// serves port servePort to serveBackend and has a peerAPI on peerAPIPort.
func guardedNetstack(t *testing.T, a *guardAllow, serveBackend net.Addr) *Impl {
	impl := makeNetstack(t, func(impl *Impl) {
		impl.ProcessLocalIPs = true
		impl.ProcessSubnets = true
		impl.GuardLoopback(a.allow)
	})
	nm := selfNetmap()
	impl.UpdateNetstackIPs(nm)
	impl.lb.ForTest().SetNetMap(nm)
	if serveBackend != nil {
		impl.lb.ForTest().SetServeConfig((&ipn.ServeConfig{TCP: map[uint16]*ipn.TCPPortHandler{
			servePort: {TCPForward: serveBackend.String()},
		}}).View())
	}
	impl.lb.ForTest().SetPeerAPIPorts(map[netip.Addr]int{guardSelf4: peerAPIPort, guardSelf6: peerAPIPort})
	impl.lb.Dialer().SetSystemDialerForTest(new(net.Dialer).DialContext)
	return impl
}

const servePort, peerAPIPort = 9443, 45678

// A SYN from a peer: forwarded to localhost, or reset by the guard, and the
// default path of everything that is not the node's own address untouched.
func TestGuardLoopbackAcceptTCP(t *testing.T) {
	tests := []struct {
		name     string
		strict   bool // strict mode; default mode closes the app's own listeners
		remoteOn bool
		open     uint16 // a TCP port opened to the tailnet
		dst      netip.AddrPort
		dialAddr string // where netstack's forwardTCP dials; "" for a RST
	}{
		{name: "socks5-is-reset", dst: netip.AddrPortFrom(guardSelf4, guardSOCKS5)},
		{name: "socks5-ipv6-is-reset", dst: netip.AddrPortFrom(guardSelf6, guardSOCKS5)},
		{name: "taildrive-proxy-is-reset", dst: netip.AddrPortFrom(guardSelf4, guardDrive)},
		{name: "socks5-opened-is-forwarded", open: guardSOCKS5, dst: netip.AddrPortFrom(guardSelf4, guardSOCKS5), dialAddr: "127.0.0.1:48115"},
		{name: "strict-socks5-opened-is-forwarded", strict: true, open: guardSOCKS5, dst: netip.AddrPortFrom(guardSelf4, guardSOCKS5), dialAddr: "127.0.0.1:48115"},
		// Another app's server is served as upstream serves it...
		{name: "adb-is-forwarded", dst: netip.AddrPortFrom(guardSelf4, guardADB), dialAddr: "127.0.0.1:5555"},
		{name: "adb-ipv6-is-forwarded", dst: netip.AddrPortFrom(guardSelf6, guardADB), dialAddr: "127.0.0.1:5555"},
		// ...unless strict mode closes it, and the person opens it again.
		{name: "strict-adb-is-reset", strict: true, dst: netip.AddrPortFrom(guardSelf4, guardADB)},
		{name: "strict-adb-opened-is-forwarded", strict: true, open: guardADB, dst: netip.AddrPortFrom(guardSelf4, guardADB), dialAddr: "127.0.0.1:5555"},
		{name: "remote-on-is-forwarded", remoteOn: true, dst: netip.AddrPortFrom(guardSelf4, guardRemote), dialAddr: "127.0.0.1:28115"},
		{name: "remote-on-ipv6-is-forwarded", remoteOn: true, dst: netip.AddrPortFrom(guardSelf6, guardRemote), dialAddr: "127.0.0.1:28115"},
		{name: "strict-remote-on-is-forwarded", strict: true, remoteOn: true, dst: netip.AddrPortFrom(guardSelf4, guardRemote), dialAddr: "127.0.0.1:28115"},
		{name: "remote-off-is-reset", dst: netip.AddrPortFrom(guardSelf4, guardRemote)},
		// Upstream would have dialed 127.0.0.1 for these.
		{name: "another-nodes-address-is-reset", remoteOn: true, dst: netip.AddrPortFrom(guardOther, guardRemote)},
		{name: "another-nodes-address-adb-is-reset", dst: netip.AddrPortFrom(guardOther, guardADB)},
		{name: "subnet-route-is-dialed", dst: netip.AddrPortFrom(guardSubnet, guardSOCKS5), dialAddr: "192.0.2.1:48115"},
		{name: "exit-node-traffic-is-dialed", dst: netip.AddrPortFrom(guardWeb, 443), dialAddr: "203.0.113.5:443"},
		{name: "strict-exit-node-traffic-is-dialed", strict: true, dst: netip.AddrPortFrom(guardWeb, 443), dialAddr: "203.0.113.5:443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := appDefault()
			if tt.strict {
				a = strictMode()
			}
			a.remote.Store(tt.remoteOn)
			if tt.open != 0 {
				a.openPort(ipproto.TCP, tt.open)
			}
			impl := guardedNetstack(t, a, nil)
			dial, dialed := recordingDialer(t)
			impl.forwardDialFunc = dial

			before := metricLoopbackRefusedTCP.Value()
			var syn []byte
			if tt.dst.Addr().Is4() {
				syn = tcp4syn(t, guardPeer, tt.dst.Addr(), 1234, tt.dst.Port())
			} else {
				syn = tcp6syn(t, tsaddr.Tailscale4To6(guardPeer), tt.dst.Addr(), 1234, tt.dst.Port())
			}
			var parsed packet.Parsed
			parsed.Decode(syn)
			if resp, _ := impl.injectInbound(&parsed, impl.tundev, nil); resp != filter.DropSilently {
				t.Fatalf("inject: got %v, want filter.DropSilently (netstack's)", resp)
			}
			client := parsed.Src.Addr()

			// acceptTCP has returned once the client has no connection in
			// flight (TestAcceptTCPLoopbackForwardVsRST); a forward hangs in
			// the recording dialer instead.
			returned := make(chan struct{})
			go func() {
				for {
					impl.mu.Lock()
					n := impl.connsInFlightByClient[client]
					impl.mu.Unlock()
					if n == 0 {
						close(returned)
						return
					}
					time.Sleep(time.Millisecond)
				}
			}()
			select {
			case addr := <-dialed:
				if tt.dialAddr == "" {
					t.Fatalf("forwarded to %s; want a RST", addr)
				}
				if addr != tt.dialAddr {
					t.Errorf("dialed %s, want %s", addr, tt.dialAddr)
				}
			case <-returned:
				if tt.dialAddr != "" {
					t.Fatalf("reset; want a dial to %s", tt.dialAddr)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("timed out")
			}

			// Only the node's own Tailscale addresses are the guard's; refusing
			// a subnet or exit-node flow would have counted here.
			wantRefusals := int64(0)
			if tt.dialAddr == "" {
				wantRefusals = 1
			}
			if got := metricLoopbackRefusedTCP.Value() - before; got != wantRefusals {
				t.Errorf("refusals counted: %d, want %d", got, wantRefusals)
			}
		})
	}
}

// Serve, the peerAPI (Taildrop, Taildrive, peer DNS) and DNS on the service IP
// are decided before the guard is asked, so closing loopback changes none of
// them. A handshake needs a client, so this connects with netstack's own dial
// to the node's address, which arrives at acceptTCP like a peer's SYN.
func TestGuardLoopbackComesAfterServeAndPeerAPI(t *testing.T) {
	serveBackend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer serveBackend.Close()
	backendGot := make(chan struct{}, 8)
	go func() {
		for {
			c, err := serveBackend.Accept()
			if err != nil {
				return
			}
			c.Close()
			backendGot <- struct{}{}
		}
	}()

	a := appDefault()
	impl := guardedNetstack(t, a, serveBackend.Addr())
	dial, dialed := recordingDialer(t)
	impl.forwardDialFunc = dial
	connect := func(dst netip.AddrPort) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := impl.DialContextTCP(ctx, dst)
		if err == nil {
			c.Close()
		}
		return err
	}

	// The same road refuses what is closed, so a connection below is not luck.
	before := metricLoopbackRefusedTCP.Value()
	if err := connect(netip.AddrPortFrom(guardSelf4, guardSOCKS5)); err == nil {
		t.Fatal("SOCKS5's port answered on the node's address")
	}
	if got := metricLoopbackRefusedTCP.Value() - before; got != 1 {
		t.Fatalf("refusals counted: %d, want 1", got)
	}
	asked := a.asked.Load()

	if err := connect(netip.AddrPortFrom(guardSelf4, servePort)); err != nil {
		t.Errorf("Serve's port: %v", err)
	}
	select {
	case <-backendGot:
	case <-time.After(5 * time.Second):
		t.Error("Serve's backend got no connection")
	}
	if err := connect(netip.AddrPortFrom(guardSelf4, peerAPIPort)); err != nil {
		t.Errorf("the peerAPI's port: %v", err)
	}
	if err := connect(netip.AddrPortFrom(tsaddr.TailscaleServiceIP(), 53)); err != nil {
		t.Errorf("DNS on the service IP: %v", err)
	}
	select {
	case addr := <-dialed:
		t.Errorf("netstack forwarded to %s", addr)
	default:
	}
	if got := a.asked.Load() - asked; got != 0 {
		t.Errorf("the allow list was asked %d times for flows decided before the guard", got)
	}
	if got := metricLoopbackRefusedTCP.Value() - before; got != 1 {
		t.Errorf("refusals counted: %d, want only the SOCKS5 one", got)
	}
}

// UDP from a peer to the node's own address: forwardUDP sends it to the same
// port on 127.0.0.1 only when that port is open.
func TestGuardLoopbackForwardUDP(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	port := uint16(backend.LocalAddr().(*net.UDPAddr).Port)

	tests := []struct {
		name   string
		policy func() *guardAllow
		open   bool
	}{
		// The port as one of the app's own, closed in default mode.
		{"default-closed-is-dropped", func() *guardAllow { a := appDefault(); a.list(ipproto.UDP, port); return a }, false},
		// The port as another app's: served.
		{"default-other-app-is-forwarded", appDefault, true},
		{"strict-is-dropped", strictMode, false},
		{"strict-opened-is-forwarded", func() *guardAllow { a := strictMode(); a.openPort(ipproto.UDP, port); return a }, true},
	}
	for _, tt := range tests {
		open := tt.open
		t.Run(tt.name, func(t *testing.T) {
			a := tt.policy()
			impl := makeNetstack(t, func(impl *Impl) {
				impl.ProcessLocalIPs = true
				impl.ProcessSubnets = true
				impl.GuardLoopback(a.allow)
			})
			impl.UpdateNetstackIPs(selfNetmap())

			// forwardUDP binds the client's port on 127.0.0.1: take a free one.
			sport := freeUDPPort(t)
			before := metricLoopbackRefusedUDP.Value()
			var parsed packet.Parsed
			parsed.Decode(udp4datagram(t, guardPeer, guardSelf4, sport, port, []byte("query")))
			if resp, _ := impl.injectInbound(&parsed, impl.tundev, nil); resp != filter.DropSilently {
				t.Fatalf("inject: got %v, want filter.DropSilently (netstack's)", resp)
			}

			wait := 500 * time.Millisecond
			if open {
				wait = 5 * time.Second
			}
			backend.SetReadDeadline(time.Now().Add(wait))
			buf := make([]byte, 64)
			n, _, err := backend.ReadFromUDP(buf)
			switch {
			case open && err != nil:
				t.Fatalf("nothing arrived on 127.0.0.1:%d: %v", port, err)
			case open && string(buf[:n]) != "query":
				t.Fatalf("got %q", buf[:n])
			case !open && err == nil:
				t.Fatalf("%q arrived on 127.0.0.1:%d though the port is closed", buf[:n], port)
			}
			if got, want := metricLoopbackRefusedUDP.Value()-before, map[bool]int64{false: 1, true: 0}[open]; got != want {
				t.Errorf("refusals counted: %d, want %d", got, want)
			}
		})
	}
}

// udp4datagram is udp4raw with a UDP checksum that covers the payload too, as
// the receive path's checksum check wants it.
func udp4datagram(tb testing.TB, src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	b := udp4raw(tb, src, dst, sport, dport, payload)
	u := header.UDP(b[header.IPv4MinimumSize:])
	u.SetChecksum(0)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber,
		tcpip.AddrFrom4Slice(src.AsSlice()), tcpip.AddrFrom4Slice(dst.AsSlice()), uint16(len(u)))
	xsum = checksum.Checksum(payload, xsum)
	u.SetChecksum(^u.CalculateChecksum(xsum))
	return b
}

func freeUDPPort(tb testing.TB) uint16 {
	tb.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		tb.Fatal(err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

// A peer's connection to a loopback address itself is never forwarded, not
// even by an exit node or a subnet router: gVisor drops the packet, while the
// packet filter of an exit node lets it through. The proxies rely on it when
// they listen on a loopback address other than 127.0.0.1 (cmd/tailscaled
// proxy_guard.go).
func TestLoopbackDestinationsNotForwarded(t *testing.T) {
	self := netip.MustParseAddr("100.64.1.2")
	src4, src6 := netip.MustParseAddr("100.64.1.9"), netip.MustParseAddr("fd7a:115c:a1e0::9")
	dialed := make(chan string, 16)
	impl := makeNetstack(t, func(impl *Impl) {
		impl.ProcessSubnets = true
		impl.ProcessLocalIPs = true
		impl.atomicIsLocalIPFunc.Store(func(a netip.Addr) bool { return a == self })
		impl.forwardDialFunc = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed <- addr
			return nil, errors.New("test: no backend")
		}
	})
	send := func(dst string) {
		t.Helper()
		d := netip.MustParseAddr(dst)
		pkt := func() []byte {
			if d.Is4() {
				return tcp4syn(t, src4, d, 40001, 48115)
			}
			return tcp6syn(t, src6, d, 40001, 48115)
		}()
		var p packet.Parsed
		p.Decode(pkt)
		if resp, _ := impl.injectInbound(&p, impl.tundev, nil); resp != filter.DropSilently {
			t.Errorf("%s: netstack did not take the packet: %v", dst, resp)
		}
	}
	for _, dst := range []string{"127.0.0.1", "127.199.44.19", "0.0.0.0", "::1", "::ffff:127.0.0.1", "::ffff:127.199.44.19"} {
		send(dst)
	}
	select {
	case addr := <-dialed:
		t.Errorf("a connection to a loopback address was forwarded to %s", addr)
	case <-time.After(time.Second):
	}
	// Others are, in the same way.
	for _, dst := range []string{"203.0.113.7", "2001:db8::7"} {
		send(dst)
		select {
		case addr := <-dialed:
			if want := netip.AddrPortFrom(netip.MustParseAddr(dst), 48115).String(); addr != want {
				t.Errorf("forwarded to %s, want %s", addr, want)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s: not forwarded; the test proves nothing", dst)
		}
	}
}
