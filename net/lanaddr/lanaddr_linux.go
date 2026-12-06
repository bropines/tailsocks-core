// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package lanaddr

// What an interface is comes from sysfs, see sysfs.go. SO_BINDTODEVICE limits
// what comes in and what goes out, for TCP and UDP. A user may set it since
// Linux 5.7, and otherwise nothing is opened.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// KindOf returns what i is, or why it is not offered.
func KindOf(i Interface) (Kind, error) { return kindInSysfs("/sys/class/net", i.Name, 0) }

func listenConfig(i Interface) net.ListenConfig {
	return net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) {
			err = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, i.Name)
		}); cerr != nil {
			return cerr
		}
		if err != nil {
			return fmt.Errorf("the port cannot be limited to %s (this needs Linux 5.7 or newer): %w", i.Name, err)
		}
		return nil
	}}
}

func listenUDP(ctx context.Context, i Interface, ip netip.Addr) (net.PacketConn, error) {
	lc := listenConfig(i)
	return lc.ListenPacket(ctx, udpNetwork(ip), netip.AddrPortFrom(ip, 0).String())
}

func checkClient(Interface, netip.Addr, func(Interface) (Kind, error)) error { return nil }

func checkUDP(func(Interface) (Kind, error)) error { return nil }
