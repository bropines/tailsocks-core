// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"tailscale.com/envknob"
	"tailscale.com/net/senderwatch"
)

// watchTaildropSender lets Taildrop notice sooner that a sender is gone, while
// it receives a file; see net/senderwatch. Off, nothing is different.
// (TailSocks desktop)
var watchTaildropSender = envknob.RegisterBool("TS_TAILDROP_WATCH_SENDER")

// watchable returns c, which was accepted for dst, or with the option the same
// connection in a form that Taildrop can watch. Only peerAPI connections
// carry its files. Nothing about the connection changes here.
func (ns *Impl) watchable(c *gonet.TCPConn, ep senderwatch.Endpoint, dst netip.AddrPort) net.Conn {
	if !watchTaildropSender() || ep == nil {
		return c
	}
	if port, ok := ns.lb.GetPeerAPIPort(dst.Addr()); !ok || port != dst.Port() {
		return c
	}
	return senderwatch.New(c, ep, senderwatch.Default, ns.logf)
}
