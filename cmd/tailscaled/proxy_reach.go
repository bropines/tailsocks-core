// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"net/netip"
	"sync/atomic"

	"tailscale.com/health"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
)

// TailSocks: proxyTailnetReach answers whether the tailnet may reach a TCP
// port of this node through netstack's road to localhost — the loopback
// guard's policy (android_loopback.go), set when that guard is installed and
// nil without it. The proxies ask it about their own port: a listener on
// 127.0.0.1 that peers are let through to is open beyond the device all the
// same, and its clients arrive from loopback like any local app's. Kept in a
// file without build tags, since the guard and the proxies are each compiled
// out by a tag of their own.
var proxyTailnetReach atomic.Pointer[func(port uint16) bool]

// proxyPeerBehind answers which peer stands behind a loopback address from
// which netstack forwards (netstack.Impl.PeerBehind), and proxyUDPOpen whether
// the app's policy leaves the proxy's UDP ports open to every peer. Both are
// set along with proxyTailnetReach, and nil without the guard.
var (
	proxyPeerBehind atomic.Pointer[func(proto string, ipport netip.AddrPort) (netip.Addr, bool)]
	proxyUDPOpen    atomic.Pointer[func() bool]

	// proxyOwnAddr answers at which address a peer reaches this node.
	proxyOwnAddr atomic.Pointer[func(peer netip.Addr) netip.Addr]
)

// TailSocks Desktop: what lan_proxy.go asks, set only on a computer with
// userspace networking. proxyPolicyKnown says why the policy is not known, if
// so. proxyClosed returns which ports belong to TailSocks and are closed by
// name, or may be. proxyRoute is netstack.Impl.RouteTo.
var (
	proxyPolicyKnown atomic.Pointer[func() error]
	proxyClosed      atomic.Pointer[func() func(proto ipproto.Proto, port uint16) bool]
	proxyRoute       atomic.Pointer[func(ip netip.Addr) (node key.NodePublic, bits int, self, ok bool)]
	proxyHealth      atomic.Pointer[health.Tracker]
)

// proxyUDPSender is the SOCKS5 server's UDPSender: a datagram must come from
// the same peer as the client's TCP connection, or, like it, from no peer.
//
// The server gives every client that uses UDP a random port. The policy cannot
// list it, and default mode lets peers through to every port that is not
// listed. Asking for each datagram instead also covers a flow that a peer had
// opened to the port before the server did, and lets a client that is a peer
// itself use UDP without opening its port to the others.
func proxyUDPSender(client, sender netip.AddrPort) bool {
	behind := proxyPeerBehind.Load()
	if behind == nil {
		return true
	}
	if open := proxyUDPOpen.Load(); open != nil && (*open)() {
		return true
	}
	clientPeer, clientIsPeer := (*behind)("tcp", client)
	senderPeer, senderIsPeer := (*behind)("udp", sender)
	return clientIsPeer == senderIsPeer && clientPeer == senderPeer
}
