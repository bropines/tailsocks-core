// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

// TailSocks desktop: see net/netns/tunnel_bypass.go.

import (
	"os"

	"tailscale.com/net/netns"
	"tailscale.com/types/logger"
)

// tunnelBypassEnv names the tunnel of the TUN service's "TUN via hev" mode.
// The layer sets it for the accounts' daemons, which run in
// userspace-networking mode. While that interface exists their sockets bind
// to the default route's interface, so they do not enter the tunnel that
// leads back into their own proxy.
const tunnelBypassEnv = "TS_TUNNEL_BYPASS"

// setTunnelBypass is called where netns is turned on or off: userspace is
// whether it is off for userspace-networking mode. Elsewhere netns already
// binds as upstream does.
func setTunnelBypass(logf logger.Logf, userspace bool) {
	tunnel := ""
	if userspace {
		tunnel = os.Getenv(tunnelBypassEnv)
	}
	netns.SetTunnelBypass(logf, tunnel)
}
