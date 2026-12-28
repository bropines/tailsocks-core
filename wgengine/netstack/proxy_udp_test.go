// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/net/socks5"
	"tailscale.com/types/ipproto"
	"tailscale.com/wgengine/filter"
)

// Peers get through to the random port that the SOCKS5 proxy gives a client
// for UDP: the app's policy closes the proxy's own port, and default mode
// serves the others. PeerBehind lets the proxy tell whose datagrams they are.
// The rule is cmd/tailscaled's proxyUDPSender, which has a test of its own.
func TestPeerBehindSOCKS5UDP(t *testing.T) {
	stranger := netip.MustParseAddr("100.64.9.9")
	for _, tt := range []struct {
		name     string
		check    bool       // the proxy asks PeerBehind
		client   netip.Addr // the peer the client's TCP connection is from, or zero
		from     netip.Addr
		received bool
	}{
		{"not checked", false, netip.Addr{}, guardPeer, true},
		{"the client is on this device", true, netip.Addr{}, guardPeer, false},
		{"the client is this peer", true, guardPeer, guardPeer, true},
		{"the client is another peer", true, guardPeer, stranger, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			allow := appDefault()
			allow.list(ipproto.TCP, uint16(ln.Addr().(*net.TCPAddr).Port))
			impl := makeNetstack(t, func(impl *Impl) {
				impl.ProcessLocalIPs = true
				impl.ProcessSubnets = true
				impl.GuardLoopback(allow.allow)
			})
			impl.UpdateNetstackIPs(selfNetmap())

			srv := &socks5.Server{Username: "user", Password: "secret", Logf: t.Logf}
			if tt.check {
				srv.UDPSender = func(client, sender netip.AddrPort) bool {
					c, cok := impl.PeerBehind("tcp", client)
					s, sok := impl.PeerBehind("udp", sender)
					return c == s && cok == sok
				}
			}
			go srv.Serve(ln)
			c, err := net.Dial("tcp4", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if tt.client.IsValid() {
				// As forwardTCP does for a connection from a peer.
				local := c.LocalAddr().(*net.TCPAddr).AddrPort()
				if err := impl.pm.RegisterIPPortIdentity("tcp", local, tt.client); err != nil {
					t.Fatal(err)
				}
				defer impl.pm.UnregisterIPPortIdentity("tcp", local)
			}
			c.SetDeadline(time.Now().Add(5 * time.Second))
			c.Write([]byte{5, 1, 2})
			io.ReadFull(c, make([]byte, 2))
			c.Write([]byte("\x01\x04user\x06secret"))
			io.ReadFull(c, make([]byte, 2))
			c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
			r := make([]byte, 10)
			if _, err := io.ReadFull(c, r); err != nil || r[1] != 0 {
				t.Fatalf("associate: %v, %v", r, err)
			}
			relay := uint16(r[8])<<8 | uint16(r[9])

			port := target.LocalAddr().(*net.UDPAddr).Port
			request := func(s string) []byte {
				return append([]byte{0, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}, s...)
			}
			got := func(wait time.Duration) string {
				target.SetReadDeadline(time.Now().Add(wait))
				b := make([]byte, 128)
				n, _, err := target.ReadFrom(b)
				if err != nil {
					return ""
				}
				return string(b[:n])
			}
			sport := freeUDPPort(t)
			// The second datagram is in the flow that the first one opened,
			// about which nobody asks the guard again.
			for _, text := range []string{"one", "two"} {
				var p packet.Parsed
				p.Decode(udp4datagram(t, tt.from, guardSelf4, sport, relay, request(text)))
				if resp, _ := impl.injectInbound(&p, impl.tundev, nil); resp != filter.DropSilently {
					t.Fatalf("inject: got %v, want filter.DropSilently (netstack's)", resp)
				}
				wait, want := 5*time.Second, text
				if !tt.received {
					wait, want = 500*time.Millisecond, ""
				}
				if s := got(wait); s != want {
					t.Errorf("%q from %v: the proxy sent on %q, want %q", text, tt.from, s, want)
				}
			}
			if tt.client.IsValid() || !tt.check {
				return
			}
			// The client itself is not affected by what the peer sent.
			own, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(relay)})
			if err != nil {
				t.Fatal(err)
			}
			defer own.Close()
			own.Write(request("own"))
			if s := got(5 * time.Second); s != "own" {
				t.Errorf("the client's own datagram: the proxy sent on %q", s)
			}
		})
	}
}
