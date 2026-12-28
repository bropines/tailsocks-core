// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

// TailSocks Desktop: the addresses of this computer itself, which are not the
// node's.
//
// GuardLoopback only closes what netstack passes on to localhost. As a subnet
// router, an app connector or an exit node it connects to the destination
// itself, and that can be an address of this computer. While the proxies are
// open to the local network, they listen there too (cmd/tailscaled's
// lan_proxy.go), so the same ports must be closed on this way.

import (
	"net"
	"net/netip"

	"tailscale.com/net/tsaddr"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
)

// GuardHost refuses the flows from the tailnet for which refuses returns true.
// It is asked about those that netstack would pass on as they are, with the
// address that it would connect to: 4via6 is already resolved. Like
// GuardLoopback, it must be called before Start, and a hook that is already
// set keeps the first word.
func (ns *Impl) GuardHost(refuses func(proto ipproto.Proto, dst netip.AddrPort) bool) {
	prevTCP, prevUDP := ns.GetTCPHandlerForFlow, ns.GetUDPHandlerForFlow
	ns.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		if prevTCP != nil {
			if h, intercept := prevTCP(src, dst); intercept {
				return h, true
			}
		}
		if !ns.refusesHost(ipproto.TCP, dst, refuses) {
			return nil, false
		}
		metricLoopbackRefusedTCP.Add(1)
		ns.logf("netstack: refused TCP from %v to %v: a port of TailSocks on this computer", src, dst)
		return nil, true // acceptTCP sends a RST
	}
	ns.GetUDPHandlerForFlow = func(src, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
		if prevUDP != nil {
			if h, intercept := prevUDP(src, dst); intercept {
				return h, true
			}
		}
		if !ns.refusesHost(ipproto.UDP, dst, refuses) {
			return nil, false
		}
		metricLoopbackRefusedUDP.Add(1)
		return nil, true // acceptUDP closes the endpoint
	}
}

func (ns *Impl) refusesHost(proto ipproto.Proto, dst netip.AddrPort, refuses func(ipproto.Proto, netip.AddrPort) bool) bool {
	ip := dst.Addr()
	if ns.isLocalToNetstack(ip) || ns.forwardsToLoopback(proto, ip) {
		return false // GuardLoopback's
	}
	if viaRange.Contains(ip) {
		ip = tsaddr.UnmapVia(ip)
	}
	return refuses(proto, netip.AddrPortFrom(ip.Unmap(), dst.Port()))
}

// RouteTo returns the peer to which netstack would send what this computer
// itself sends to ip, and the length of the route's prefix: 0 is an exit node.
// self says that it would not leave this computer at all: ip is one of the
// node's own addresses, or of a service that this node serves.
func (ns *Impl) RouteTo(ip netip.Addr) (node key.NodePublic, bits int, self, ok bool) {
	if ns.isLocalToNetstack(ip) {
		return node, 0, true, true
	}
	if ns.lb == nil {
		return node, 0, false, false
	}
	p, ok := ns.lb.PeerForIP(ip)
	if !ok || !p.Node.Valid() {
		return node, 0, false, false
	}
	return p.Node.Key(), p.Route.Bits(), p.IsSelf, true
}
