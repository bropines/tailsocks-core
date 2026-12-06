// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netns

import (
	"net"

	"tailscale.com/net/netknob"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
)

// NewUnproxiedDialer is NewDialer without the SOCKS5 proxy of ALL_PROXY.
// (TailSocks desktop)
func NewUnproxiedDialer(logf logger.Logf, netMon *netmon.Monitor) *net.Dialer {
	if netMon == nil {
		panic("netns.NewUnproxiedDialer called with nil netMon")
	}
	d := &net.Dialer{KeepAlive: netknob.PlatformTCPKeepAlive()}
	if !disabled.Load() {
		d.Control = control(logf, netMon)
	} else {
		d.Control = tunnelBypassControl(logf, netMon) // see tunnel_bypass.go
	}
	return d
}
