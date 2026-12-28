// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netns

// TailSocks desktop: a tailscaled in userspace-networking mode whose own
// sockets must not enter a TUN that carries its own proxy.
//
// In "TUN via hev" mode the TUN service routes the whole system into a tunnel
// whose far end is this tailscaled's SOCKS5 proxy. Upstream turns netns off in
// userspace-networking mode, so control, DERP, magicsock's UDP and the rest
// would follow those routes back into the same proxy: a loop, no connection.
// The service lets out the sockets that are bound to the interface of the
// default route (Linux: a rule "oif <interface> lookup main" for each
// interface; macOS: a default route scoped to that interface; Windows: the
// default route stays, the tunnel has more specific ones).
//
// So, with SetTunnelBypass, netns binds the sockets again while the named
// tunnel exists, as it does outside userspace mode: macOS and Windows as
// upstream does, Linux always with SO_BINDTODEVICE and never silently without
// it (tunnel_bypass_linux.go). Without the tunnel nothing changes: sockets
// stay unbound as upstream leaves them in this mode, so a proxy account
// keeps reaching networks behind other interfaces and other VPNs.

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"syscall"

	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
)

var tunnelBypass atomic.Pointer[string]

// SetTunnelBypass makes the sockets of a process in which netns is off bind
// to the default route's interface while the interface tunnel exists. An
// empty name turns it off. Call it before the sockets are made.
func SetTunnelBypass(logf logger.Logf, tunnel string) {
	old := TunnelBypass()
	if tunnel == "" {
		tunnelBypass.Store(nil)
	} else {
		tunnelBypass.Store(&tunnel)
	}
	if old != tunnel {
		logf("netns: tunnel bypass changed from %q to %q", old, tunnel)
	}
}

// TunnelBypass is the tunnel of SetTunnelBypass, or "".
func TunnelBypass() string {
	if p := tunnelBypass.Load(); p != nil {
		return *p
	}
	return ""
}

// interfaceExists is asked at each socket, so that it is never stale. The
// sockets made before the tunnel stay unbound until they are made again.
var interfaceExists = func(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

// bypassControlFor is bypassControl, and something else in tests.
var bypassControlFor = bypassControl

// tunnelBypassControl is the Control of the sockets while netns is off: nil
// without SetTunnelBypass.
func tunnelBypassControl(logf logger.Logf, netMon *netmon.Monitor) func(network, address string, c syscall.RawConn) error {
	if TunnelBypass() == "" {
		return nil
	}
	bind := bypassControlFor(logf, netMon)
	return func(network, address string, c syscall.RawConn) error {
		tunnel := TunnelBypass()
		if tunnel == "" || !interfaceExists(tunnel) {
			return nil // as upstream in userspace-networking mode
		}
		return bind(network, address, c)
	}
}

// bypassInterface chooses the interface to bind to from the default route's
// one: never loopback, the tunnel itself or a Tailscale interface. Without
// one there is no connection, with the reason: an unbound socket would loop.
func bypassInterface(tunnel, def string, err error) (string, error) {
	switch {
	case err != nil:
		return "", fmt.Errorf("no default route outside the tunnel %s: %w", tunnel, err)
	case def == "":
		return "", fmt.Errorf("no default route outside the tunnel %s", tunnel)
	case def == "lo" || def == tunnel || strings.HasPrefix(def, "tailscale"):
		return "", fmt.Errorf("the default route is on %s, not outside the tunnel %s", def, tunnel)
	}
	return def, nil
}

var errNoBypass = errors.New("netns: this socket cannot be kept out of the tunnel")
