// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy

package main

// TailSocks Desktop: SOCKS5's UDP and the peers of this daemon.
//
// A peer's datagram is taken only while the person has opened this account's
// SOCKS5 proxy to the tailnet. "proxy-udp open" in the policy does not change
// that: it only switches off the comparison in proxyUDPSender.
//
// Closing the proxy keeps the connections that peers already have, and with
// them their UDP. But from then on guardProxyDial lets the proxy connect to
// this computer again, so also to the UDP ports of other accounts, for which
// this daemon would look like a local program. So peers' datagrams stop at
// once. The policy may still change between this check and the dial that
// follows it. Therefore SOCKS5 connects no UDP to this computer for a minute
// after a peer's datagram, whatever the policy says by then.

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"
)

const peerUDPGuard = time.Minute

// sender is socks5.Server.UDPSender.
func (r *udpRelays) sender(client, sender netip.AddrPort) bool {
	if isPeer("tcp", client) || isPeer("udp", sender) {
		if !r.openToPeers() {
			return false
		}
		now := time.Now()
		r.peerAt.Store(&now)
	}
	return proxyUDPSender(client, sender)
}

// guardDial wraps the dialer of guardProxyDial.
func (r *udpRelays) guardDial(dial proxyDialFunc) proxyDialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		at := r.peerAt.Load()
		guarded := strings.HasPrefix(network, "udp") && at != nil && time.Since(*at) < peerUDPGuard
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if guarded && addrIsLoopback(c.RemoteAddr()) {
			c.Close() // connecting has sent nothing
			return nil, errProxyLoopback
		}
		return c, nil
	}
}
