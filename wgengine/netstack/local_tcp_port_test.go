// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

// TailSocks: Impl.ProcessLocalTCPPort — one TCP port of the node's own
// addresses stays netstack's when the rest belong to the host (a real TUN).

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/netmap"
	"tailscale.com/wgengine/filter"
)

func TestProcessLocalTCPPort(t *testing.T) {
	const kept = 28115
	keep := func(port uint16) bool { return port == kept }
	peer4 := netip.MustParseAddr("100.101.102.103")
	peer6 := netip.MustParseAddr("fd7a:115c:a1e0:ab12:4843:cd96:6265:6667")
	self4 := netip.MustParseAddr("100.101.102.104")
	self6 := netip.MustParseAddr("fd7a:115c:a1e0:ab12:4843:cd96:6265:6668")
	subnet := netip.MustParseAddr("192.0.2.1")

	tests := []struct {
		name     string
		hook     func(uint16) bool
		localIPs bool
		pkt      packet.Parsed
		want     bool
	}{
		{
			name: "syn-to-the-kept-port",
			hook: keep,
			pkt:  packet.Parsed{IPVersion: 4, IPProto: ipproto.TCP, Src: netip.AddrPortFrom(peer4, 1234), Dst: netip.AddrPortFrom(self4, kept), TCPFlags: packet.TCPSyn},
			want: true,
		},
		{
			// Every packet of the flow, not only the one that opens it:
			// nothing else in this mode would claim the rest.
			name: "ack-to-the-kept-port",
			hook: keep,
			pkt:  packet.Parsed{IPVersion: 4, IPProto: ipproto.TCP, Src: netip.AddrPortFrom(peer4, 1234), Dst: netip.AddrPortFrom(self4, kept), TCPFlags: packet.TCPAck},
			want: true,
		},
		{
			name: "ipv6",
			hook: keep,
			pkt:  packet.Parsed{IPVersion: 6, IPProto: ipproto.TCP, Src: netip.AddrPortFrom(peer6, 1234), Dst: netip.AddrPortFrom(self6, kept), TCPFlags: packet.TCPSyn},
			want: true,
		},
		{
			name: "another-port-is-the-hosts",
			hook: keep,
			pkt:  packet.Parsed{IPVersion: 4, IPProto: ipproto.TCP, Src: netip.AddrPortFrom(peer4, 1234), Dst: netip.AddrPortFrom(self4, kept+1), TCPFlags: packet.TCPSyn},
		},
		{
			name: "udp-is-the-hosts",
			hook: keep,
			pkt:  packet.Parsed{IPVersion: 4, IPProto: ipproto.UDP, Src: netip.AddrPortFrom(peer4, 1234), Dst: netip.AddrPortFrom(self4, kept)},
		},
		{
			name: "not-this-nodes-address",
			hook: keep,
			pkt:  packet.Parsed{IPVersion: 4, IPProto: ipproto.TCP, Src: netip.AddrPortFrom(peer4, 1234), Dst: netip.AddrPortFrom(subnet, kept), TCPFlags: packet.TCPSyn},
		},
		{
			name: "hook-says-no",
			hook: func(uint16) bool { return false },
			pkt:  packet.Parsed{IPVersion: 4, IPProto: ipproto.TCP, Src: netip.AddrPortFrom(peer4, 1234), Dst: netip.AddrPortFrom(self4, kept), TCPFlags: packet.TCPSyn},
		},
		{
			name: "no-hook",
			pkt:  packet.Parsed{IPVersion: 4, IPProto: ipproto.TCP, Src: netip.AddrPortFrom(peer4, 1234), Dst: netip.AddrPortFrom(self4, kept), TCPFlags: packet.TCPSyn},
		},
		{
			// With ProcessLocalIPs netstack has the port already and the hook
			// is not what decides.
			name:     "local-ips-need-no-hook",
			localIPs: true,
			hook:     func(uint16) bool { t.Error("the hook was asked though netstack takes every port"); return false },
			pkt:      packet.Parsed{IPVersion: 4, IPProto: ipproto.TCP, Src: netip.AddrPortFrom(peer4, 1234), Dst: netip.AddrPortFrom(self4, kept), TCPFlags: packet.TCPSyn},
			want:     true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			impl := makeNetstack(t, func(impl *Impl) {
				impl.ProcessLocalIPs = tt.localIPs
				impl.ProcessSubnets = false
				impl.ProcessLocalTCPPort = tt.hook
				impl.atomicIsLocalIPFunc.Store(looksLikeATailscaleSelfAddress)
			})
			if got := impl.shouldProcessInbound(&tt.pkt, nil); got != tt.want {
				t.Errorf("shouldProcessInbound = %v, want %v", got, tt.want)
			}
		})
	}
}

// A connection to the kept port takes the default forwarding path although
// ProcessLocalIPs is off: netstack dials the same port on localhost and
// registers the peer for that socket in the proxy map, which is all LocalAPI
// whois has to go on. A port that is not kept is left to the host untouched.
func TestProcessLocalTCPPortForwards(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	kept := ln.Addr().(*net.TCPAddr).AddrPort().Port()

	impl := makeNetstack(t, func(impl *Impl) {
		impl.ProcessLocalIPs = false
		impl.ProcessSubnets = false
		impl.ProcessLocalTCPPort = func(port uint16) bool { return port == kept }
	})

	peer := netip.MustParseAddr("100.101.102.103")
	self := netip.MustParseAddr("100.101.102.104")
	// The node's address reaches netstack the way it does in the daemon,
	// from the network map.
	impl.UpdateNetstackIPs(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{Addresses: []netip.Prefix{netip.PrefixFrom(self, 32)}}).View(),
	})

	var parsed packet.Parsed
	parsed.Decode(tcp4syn(t, peer, self, 1234, kept+1))
	if resp, _ := impl.injectInbound(&parsed, impl.tundev, nil); resp != filter.Accept {
		t.Errorf("a port that is not kept: got %v, want filter.Accept (the host's)", resp)
	}

	parsed.Decode(tcp4syn(t, peer, self, 1234, kept))
	if resp, _ := impl.injectInbound(&parsed, impl.tundev, nil); resp != filter.DropSilently {
		t.Fatalf("the kept port: got %v, want filter.DropSilently (netstack's)", resp)
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		accepted <- c
	}()
	select {
	case c := <-accepted:
		defer c.Close()
		from := c.RemoteAddr().(*net.TCPAddr).AddrPort()
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if got, ok := impl.pm.WhoIsIPPort("tcp", from); !ok || got != peer {
			t.Errorf("proxy map for %v: got %v, %v; want %v", from, got, ok, peer)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("netstack did not forward the connection to localhost")
	}
}
