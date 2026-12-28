// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package netns

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
)

// defaultRouteInterface is the main table's default route: rules of the TUN
// service send the tunnel's traffic through a table of its own.
var defaultRouteInterface = netmon.DefaultRouteInterface

// bypassControl binds with SO_BINDTODEVICE, which Linux 5.7 and newer allow
// without rights. Never SO_MARK, also as root: the TUN service lets out the
// sockets by their interface, it has no rule for tailscaled's mark. Unlike
// upstream's controlC a failure is never ignored: the socket would loop.
func bypassControl(logger.Logf, *netmon.Monitor) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if isLocalhost(address) {
			return nil
		}
		tunnel := TunnelBypass()
		def, err := defaultRouteInterface()
		ifc, err := bypassInterface(tunnel, def, err)
		if err != nil {
			return fmt.Errorf("%w: %v", errNoBypass, err)
		}
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifc)
		}); err != nil {
			return fmt.Errorf("RawConn.Control on %T: %w", c, err)
		}
		if sockErr != nil {
			return fmt.Errorf("%w: binding it to %s (SO_BINDTODEVICE, which needs Linux 5.7 or newer without rights): %v", errNoBypass, ifc, sockErr)
		}
		return nil
	}
}
