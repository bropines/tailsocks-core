// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

// TailSocks: which tailnet flows netstack may hand to localhost.

import (
	"net"
	"net/netip"

	"tailscale.com/net/tsaddr"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/nettype"
	"tailscale.com/util/clientmetric"
)

var (
	metricLoopbackRefusedTCP = clientmetric.NewCounter("netstack_tcp_loopback_refused")
	metricLoopbackRefusedUDP = clientmetric.NewCounter("netstack_udp_loopback_refused")
)

// GuardLoopback limits what netstack's default path hands to localhost.
//
// Upstream, a TCP flow addressed to a Tailscale IP that nothing took before —
// DNS on the service IP, Serve and Funnel, the peerAPI (Taildrop, Taildrive,
// peer DNS), Tailscale SSH and the web client, Tailscale Services — is
// forwarded to the same port on 127.0.0.1 (acceptTCP), and a UDP flow to one
// of the node's own addresses likewise (forwardUDP). Every loopback listener
// on the machine thereby serves every peer the packet filter lets in. On
// Android, where userspace networking is the default and the apps' local
// proxies listen on 127.0.0.1 without a password, that is a relay into the
// device's network and the internet, and a door to whatever those listeners
// do under this device's identity.
//
// With the guard such a flow reaches localhost only when it is addressed to
// one of this node's own addresses and allow approves its protocol and
// destination port — on Android every port but the app's own listeners by
// default, only the ones opened in strict mode (cmd/tailscaled
// android_loopback.go). Every other one is refused: TCP with a RST, UDP by
// dropping the flow. Flows the default path does not send to localhost —
// subnet routes, an exit node's traffic, 4via6, the service IP — are left to
// it as they are, and so is everything handled before the hook.
//
// The guard takes the GetTCPHandlerForFlow and GetUDPHandlerForFlow hooks;
// one already set keeps the first word. It must be installed before Start.
func (ns *Impl) GuardLoopback(allow func(proto ipproto.Proto, port uint16) bool) {
	prevTCP, prevUDP := ns.GetTCPHandlerForFlow, ns.GetUDPHandlerForFlow
	ns.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		if prevTCP != nil {
			if h, intercept := prevTCP(src, dst); intercept {
				return h, true
			}
		}
		if !ns.refusesLoopback(ipproto.TCP, dst, allow) {
			return nil, false
		}
		metricLoopbackRefusedTCP.Add(1)
		ns.logf("netstack: refused TCP from %v to %v: not open to the tailnet", src, dst)
		return nil, true // acceptTCP sends a RST
	}
	ns.GetUDPHandlerForFlow = func(src, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
		if prevUDP != nil {
			if h, intercept := prevUDP(src, dst); intercept {
				return h, true
			}
		}
		if !ns.refusesLoopback(ipproto.UDP, dst, allow) {
			return nil, false
		}
		metricLoopbackRefusedUDP.Add(1)
		return nil, true // acceptUDP closes the endpoint
	}
}

// refusesLoopback reports whether the guard refuses a flow to dst that the
// default path would forward to localhost.
func (ns *Impl) refusesLoopback(proto ipproto.Proto, dst netip.AddrPort, allow func(ipproto.Proto, uint16) bool) bool {
	if !ns.forwardsToLoopback(proto, dst.Addr()) {
		return false
	}
	// A Tailscale IP that is not this node's — reachable here as an exit
	// node's or a subnet router's destination — is never this device's to open.
	if !ns.isLocalIP(dst.Addr()) {
		return true
	}
	return allow == nil || !allow(proto, dst.Port())
}

// forwardsToLoopback reports whether the default path, past the flow hooks,
// sends a flow to dst to localhost: acceptTCP's isTailscaleIP case and
// forwardUDP's isLocal one. The service IP is acceptTCP's and acceptUDP's own
// business (DNS, the debug loopback port, a RST or a drop for the rest).
func (ns *Impl) forwardsToLoopback(proto ipproto.Proto, dst netip.Addr) bool {
	switch proto {
	case ipproto.TCP:
		return tsaddr.IsTailscaleIP(dst) && !viaRange.Contains(dst) && dst != serviceIP && dst != serviceIPv6
	case ipproto.UDP:
		return ns.isLocalIP(dst)
	}
	return false
}

// PeerBehind returns the peer whose flow to this node's own address netstack
// forwards to localhost from ipport, if there is one. proto is "tcp" or "udp".
// It does not wait; see proxymap.Mapper.Peer.
func (ns *Impl) PeerBehind(proto string, ipport netip.AddrPort) (peer netip.Addr, ok bool) {
	return ns.pm.Peer(proto, ipport)
}

// OwnAddr returns this node's Tailscale address of peer's family, at which
// peer reaches it, or the zero Addr.
func (ns *Impl) OwnAddr(peer netip.Addr) netip.Addr {
	if ns.lb == nil {
		return netip.Addr{}
	}
	nm := ns.lb.NetMapNoPeers()
	if nm == nil {
		return netip.Addr{}
	}
	for _, pfx := range nm.GetAddresses().All() {
		if pfx.IsSingleIP() && pfx.Addr().Is4() == peer.Is4() {
			return pfx.Addr()
		}
	}
	return netip.Addr{}
}
