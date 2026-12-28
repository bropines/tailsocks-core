// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package socks5

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// udpAssociation signs in to srv over a connection from the address local
// ("" for any), announces announced as the address of its datagrams, and
// returns the address of the relay.
func udpAssociation(t *testing.T, srv *Server, bind, local string, announced netip.AddrPort) *net.UDPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", bind)
	if err != nil {
		t.Skipf("no %s here: %v", bind, err)
	}
	t.Cleanup(func() { ln.Close() })
	go srv.Serve(ln)
	d := net.Dialer{Timeout: 5 * time.Second}
	if local != "" {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.MustParseAddrPort(local))
	}
	c, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Skipf("cannot connect from %q: %v", local, err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 2})
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("\x01\x04user\x06secret"))
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	req := []byte{5, 3, 0, 1}
	if announced.Addr().Is6() {
		req[3] = 4
	}
	req = append(req, announced.Addr().AsSlice()...)
	c.Write(append(req, byte(announced.Port()>>8), byte(announced.Port())))
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil || head[1] != 0 {
		t.Fatalf("associate: %v, %v", head, err)
	}
	rest := make([]byte, 6)
	if head[3] == 4 {
		rest = make([]byte, 18)
	}
	if _, err := io.ReadFull(c, rest); err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Time{})
	n := len(rest) - 2
	return &net.UDPAddr{IP: rest[:n], Port: int(rest[n])<<8 | int(rest[n+1])}
}

type udpPeer struct {
	*net.UDPConn
	target *net.UDPAddr
}

func (p udpPeer) ask(s string) {
	p.Write(append([]byte{0, 0, 0, 1, 127, 0, 0, 1, byte(p.target.Port >> 8), byte(p.target.Port)}, s...))
}

// answer is what came back, or "".
func (p udpPeer) answer(wait time.Duration) string {
	p.SetReadDeadline(time.Now().Add(wait))
	b := make([]byte, 2048)
	n, err := p.Read(b)
	if err != nil || n < 10 {
		return ""
	}
	return string(b[10:n])
}

func udpPeerTo(t *testing.T, relay, target *net.UDPAddr, local string) udpPeer {
	t.Helper()
	var localAddr *net.UDPAddr
	if local != "" {
		localAddr = net.UDPAddrFromAddrPort(netip.MustParseAddrPort(local))
	}
	c, err := net.DialUDP("udp", localAddr, relay)
	if err != nil {
		t.Skipf("cannot send from %q: %v", local, err)
	}
	t.Cleanup(func() { c.Close() })
	return udpPeer{c, target}
}

// slowEcho answers after a while, so that a datagram fits in between.
func slowEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			s := append([]byte("re: "), b[:n]...)
			time.AfterFunc(200*time.Millisecond, func() { pc.WriteTo(s, from) })
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

type logLines struct {
	mu      sync.Mutex
	entries []string
}

func (lines *logLines) logf(format string, args ...any) {
	lines.mu.Lock()
	defer lines.mu.Unlock()
	lines.entries = append(lines.entries, fmt.Sprintf(format, args...))
}

func (lines *logLines) dropped() (n int, all string) {
	lines.mu.Lock()
	defer lines.mu.Unlock()
	for _, s := range lines.entries {
		if strings.Contains(s, "dropped") {
			n++
		}
	}
	return n, strings.Join(lines.entries, "\n")
}

var unannounced = netip.MustParseAddrPort("0.0.0.0:0")

// Once the client has sent something, nobody else can use its relay or get
// its answers, and the client goes on as before.
func TestUDPStranger(t *testing.T) {
	target := slowEcho(t)
	var logs logLines
	srv := &Server{Username: "user", Password: "secret", Logf: logs.logf}
	relay := udpAssociation(t, srv, "127.0.0.1:0", "", unannounced)
	client, stranger := udpPeerTo(t, relay, target, ""), udpPeerTo(t, relay, target, "")

	client.Write([]byte("not a request")) // does not count
	client.ask("one")
	time.Sleep(50 * time.Millisecond)
	for range 20 {
		stranger.ask("stranger")
	}
	if got := client.answer(5 * time.Second); got != "re: one" {
		t.Errorf("the client got %q", got)
	}
	client.ask("two")
	if got := client.answer(5 * time.Second); got != "re: two" {
		t.Errorf("then the client got %q", got)
	}
	if got := stranger.answer(500 * time.Millisecond); got != "" {
		t.Errorf("the stranger got %q", got)
	}
	if n, all := logs.dropped(); n != 1 {
		t.Errorf("%d lines about dropped datagrams, want 1 a minute:\n%s", n, all)
	}
}

// A datagram that is no request does not take the client's place.
func TestUDPGarbageTakesNoPlace(t *testing.T) {
	target := slowEcho(t)
	relay := udpAssociation(t, &Server{Username: "user", Password: "secret", Logf: t.Logf}, "127.0.0.1:0", "", unannounced)
	client, stranger := udpPeerTo(t, relay, target, ""), udpPeerTo(t, relay, target, "")
	stranger.Write([]byte{1, 2, 3})
	time.Sleep(50 * time.Millisecond)
	client.ask("one")
	if got := client.answer(5 * time.Second); got != "re: one" {
		t.Errorf("the client got %q", got)
	}
}

// A port that the client announced is its own from the start. An address that
// is not its own, such as that of the site, is not taken for its port.
func TestUDPAnnouncedPort(t *testing.T) {
	for _, tt := range []struct {
		ip     string
		counts bool
	}{
		{"0.0.0.0", true}, {"127.0.0.1", true}, {"::", true}, {"203.0.113.5", false}, {"::1", false},
	} {
		t.Run(tt.ip, func(t *testing.T) {
			target := slowEcho(t)
			own, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			port := own.LocalAddr().(*net.UDPAddr).Port
			own.Close()
			ap := netip.AddrPortFrom(netip.MustParseAddr(tt.ip), uint16(port))
			relay := udpAssociation(t, &Server{Username: "user", Password: "secret", Logf: t.Logf}, "127.0.0.1:0", "", ap)
			other := udpPeerTo(t, relay, target, "")
			client := udpPeerTo(t, relay, target, fmt.Sprintf("127.0.0.1:%d", port))
			other.ask("first")
			if got, want := other.answer(time.Second), map[bool]string{true: "", false: "re: first"}[tt.counts]; got != want {
				t.Errorf("another port, first: got %q, want %q", got, want)
			}
			if tt.counts {
				client.ask("one")
				if got := client.answer(5 * time.Second); got != "re: one" {
					t.Errorf("the client got %q", got)
				}
			}
		})
	}
}

// Datagrams must come from the IP address of the TCP connection, also over
// IPv6 and when the proxy listens on every address.
func TestUDPSenderIP(t *testing.T) {
	check := func(client, from string) string {
		t.Helper()
		s, err := newUDPSender(
			net.TCPAddrFromAddrPort(netip.MustParseAddrPort(client)),
			net.TCPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:48115")),
			socksAddr{addr: "0.0.0.0"},
		)
		if err != nil {
			t.Fatal(err)
		}
		_, why := s.check(net.UDPAddrFromAddrPort(netip.MustParseAddrPort(from)), nil)
		return why
	}
	for _, tt := range []struct {
		client, from string
		ok           bool
	}{
		{"192.168.1.5:1000", "192.168.1.5:2000", true},
		{"192.168.1.5:1000", "192.168.1.6:1000", false},
		{"[::ffff:192.168.1.5]:1000", "192.168.1.5:2000", true},
		{"192.168.1.5:1000", "[::ffff:192.168.1.5]:2000", true},
		{"[2001:db8::5]:1000", "[2001:db8::5]:2000", true},
		{"[2001:db8::5]:1000", "[2001:db8::6]:2000", false},
		{"[fe80::5%wlan0]:1000", "[fe80::5%wlan0]:2000", true},
		{"[fe80::5%wlan0]:1000", "[fe80::5%rmnet0]:2000", false},
		{"127.0.0.1:1000", "[::1]:2000", false},
	} {
		if why := check(tt.client, tt.from); (why == "") != tt.ok {
			t.Errorf("client %s, datagram from %s: %q, want allowed %v", tt.client, tt.from, why, tt.ok)
		}
	}

	for _, bind := range []string{"127.0.0.1:0", "0.0.0.0:0", "[::1]:0", "[::]:0"} {
		t.Run(bind, func(t *testing.T) {
			target := slowEcho(t)
			srv := &Server{Username: "user", Password: "secret", Logf: t.Logf}
			relay := udpAssociation(t, srv, bind, "", unannounced)
			client := udpPeerTo(t, relay, target, "")
			client.ask("one")
			if got := client.answer(5 * time.Second); got != "re: one" {
				t.Errorf("got %q", got)
			}
		})
	}
	t.Run("another_address_of_this_device", func(t *testing.T) {
		target := slowEcho(t)
		relay := udpAssociation(t, &Server{Username: "user", Password: "secret", Logf: t.Logf}, "127.0.0.1:0", "127.0.0.1:0", unannounced)
		other := udpPeerTo(t, relay, target, "127.0.0.2:0") // only on Linux
		other.ask("first")
		if got := other.answer(time.Second); got != "" {
			t.Errorf("another address got %q", got)
		}
		client := udpPeerTo(t, relay, target, "")
		client.ask("one")
		if got := client.answer(5 * time.Second); got != "re: one" {
			t.Errorf("the client got %q", got)
		}
	})
}

// Server.UDPSender is asked about every datagram, also the client's own port
// once it has been remembered.
func TestUDPSenderAsked(t *testing.T) {
	target := slowEcho(t)
	var mu sync.Mutex
	allowed := true
	var tcp, udp netip.AddrPort
	srv := &Server{Username: "user", Password: "secret", Logf: t.Logf, UDPSender: func(client, sender netip.AddrPort) bool {
		mu.Lock()
		defer mu.Unlock()
		tcp, udp = client, sender
		return allowed
	}}
	relay := udpAssociation(t, srv, "127.0.0.1:0", "", unannounced)
	client := udpPeerTo(t, relay, target, "")
	client.ask("one")
	if got := client.answer(5 * time.Second); got != "re: one" {
		t.Fatalf("allowed: got %q", got)
	}
	mu.Lock()
	if want := client.LocalAddr().(*net.UDPAddr).AddrPort(); udp != want || !tcp.IsValid() || tcp == udp {
		t.Errorf("asked about client %v, sender %v; want the sender %v", tcp, udp, want)
	}
	allowed = false
	mu.Unlock()
	client.ask("two")
	if got := client.answer(time.Second); got != "" {
		t.Errorf("no longer allowed: got %q", got)
	}
}

// On loopback, clients such as AdGuard's DnsLibs may mistakenly announce the
// proxy's own TCP address and port during UDP ASSOCIATE (DnsLibs#288).
// That port must be ignored so the first real datagram's port is learned
// while still rejecting datagrams from a different port afterwards.
func TestUDPSenderIgnoresProxyLocalAddr(t *testing.T) {
	for _, tt := range []struct {
		name      string
		client    string
		local     string
		announced socksAddr
		wantPort  uint16
	}{
		{"loopback v4 proxy addr", "127.0.0.1:50000", "127.0.0.1:48115", socksAddr{addr: "127.0.0.1", port: 48115}, 0},
		{"loopback v4-mapped proxy addr", "127.0.0.1:50000", "[::ffff:127.0.0.1]:48115", socksAddr{addr: "127.0.0.1", port: 48115}, 0},
		{"loopback v6 proxy addr", "[::1]:50000", "[::1]:48115", socksAddr{addr: "::1", port: 48115}, 0},
		{"different port still honored", "127.0.0.1:50000", "127.0.0.1:48115", socksAddr{addr: "127.0.0.1", port: 45815}, 45815},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, err := newUDPSender(
				net.TCPAddrFromAddrPort(netip.MustParseAddrPort(tt.client)),
				net.TCPAddrFromAddrPort(netip.MustParseAddrPort(tt.local)),
				tt.announced,
			)
			if err != nil {
				t.Fatal(err)
			}
			if s.port != tt.wantPort {
				t.Fatalf("port=%d, want %d", s.port, tt.wantPort)
			}
		})
	}

	s, err := newUDPSender(
		net.TCPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:50000")),
		net.TCPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:48115")),
		socksAddr{addr: "127.0.0.1", port: 48115},
	)
	if err != nil {
		t.Fatal(err)
	}
	first, why := s.check(net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:45815")), nil)
	if why != "" {
		t.Fatalf("first datagram rejected: %q", why)
	}
	s.sender = first
	if _, why := s.check(net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:45816")), nil); why != "not the port the client uses" {
		t.Fatalf("second port: got %q, want %q", why, "not the port the client uses")
	}
}
