// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios && !ts_macext

package tsdial

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

func init() { defaultTunnelSystem = darwinTunnel{} }

// darwinTunnel is the tailscaled that opens its own utun, not the official
// apps' extensions: upstream binds those itself.
type darwinTunnel struct{}

func (darwinTunnel) own() ([]netip.Addr, error) { return ownAddresses() }

func (darwinTunnel) tunnel(name string) (t tunnelIface, err error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return t, err
	}
	if iface.Flags&net.FlagUp == 0 {
		return t, fmt.Errorf("%s is down", name)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return t, err
	}
	return tunnelIface{index: iface.Index, addrs: ipsOf(addrs)}, nil
}

// bind sets IP_BOUND_IF or IPV6_BOUND_IF and reads it back. What the kernel
// does without a route on that interface, or after the interface is gone, is
// not documented (NOT CONFIRMED). That is why pf looks at the source address.
func (darwinTunnel) bind(c syscall.RawConn, v6 bool, index int) error {
	level, opt := unix.IPPROTO_IP, unix.IP_BOUND_IF
	if v6 {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	}
	var got int
	var err error
	if cerr := c.Control(func(fd uintptr) {
		if err = unix.SetsockoptInt(int(fd), level, opt, index); err == nil {
			got, err = unix.GetsockoptInt(int(fd), level, opt)
		}
	}); cerr != nil {
		return cerr
	}
	if err == nil && got != index {
		err = fmt.Errorf("the socket is bound to interface %d instead of %d", got, index)
	}
	return err
}
