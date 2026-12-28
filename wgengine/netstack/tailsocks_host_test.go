// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"net/netip"
	"testing"

	"tailscale.com/net/tsaddr"
	"tailscale.com/types/ipproto"
)

// A flow to an address of this computer itself is refused, also as 4via6, and
// every other one is left alone. Without GuardHost none is refused: that is
// the control.
func TestGuardHost(t *testing.T) {
	lan := netip.MustParseAddr("192.168.1.5")
	lan6 := netip.MustParseAddr("fd12::5")
	const port = 41001
	var asked []netip.AddrPort
	refuses := func(proto ipproto.Proto, dst netip.AddrPort) bool {
		asked = append(asked, dst)
		return dst.Port() == port && (dst.Addr() == lan || dst.Addr() == lan6)
	}
	via, err := tsaddr.MapVia(7, netip.PrefixFrom(lan, 32))
	if err != nil {
		t.Fatal(err)
	}
	src := netip.AddrPortFrom(guardPeer, 1234)
	for _, guarded := range []bool{true, false} {
		impl := makeNetstack(t, func(impl *Impl) {
			if guarded {
				impl.GuardHost(refuses)
			}
			impl.GuardLoopback(func(ipproto.Proto, uint16) bool { return true })
		})
		impl.UpdateNetstackIPs(selfNetmap())
		for _, tt := range []struct {
			dst    netip.Addr
			port   uint16
			refuse bool
		}{
			{lan, port, true},
			{lan6, port, true},
			{via.Addr(), port, true},
			{lan, port + 1, false},
			{guardSubnet, port, false},
			{guardWeb, port, false},
			{guardSelf4, port, false}, // GuardLoopback's
			{guardSelf6, port, false},
			{tsaddr.TailscaleServiceIP(), port, false},
		} {
			dst := netip.AddrPortFrom(tt.dst, tt.port)
			want := guarded && tt.refuse
			if h, got := impl.GetTCPHandlerForFlow(src, dst); got != want || h != nil {
				t.Errorf("guarded %v: TCP to %v: refused = %v", guarded, dst, got)
			}
			if h, got := impl.GetUDPHandlerForFlow(src, dst); got != want || h != nil {
				t.Errorf("guarded %v: UDP to %v: refused = %v", guarded, dst, got)
			}
		}
	}
	for _, a := range asked {
		if a.Addr() == guardSelf4 || a.Addr() == guardSelf6 || a.Addr() == via.Addr() {
			t.Errorf("asked about %v", a)
		}
	}
}

// This node's own addresses do not leave the computer, and others do.
func TestRouteToSelf(t *testing.T) {
	impl := makeNetstack(t, func(*Impl) {})
	impl.UpdateNetstackIPs(selfNetmap())
	for ip, want := range map[netip.Addr]bool{
		guardSelf4: true, guardSelf6: true,
		tsaddr.TailscaleServiceIP(): true, tsaddr.TailscaleServiceIPv6(): true,
		guardOther: false, guardWeb: false,
	} {
		if _, _, self, _ := impl.RouteTo(ip); self != want {
			t.Errorf("RouteTo(%v): self = %v", ip, self)
		}
	}
}
