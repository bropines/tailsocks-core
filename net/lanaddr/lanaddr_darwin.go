// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios

package lanaddr

// On macOS only a driver chooses the name of its interfaces, and nobody can
// rename one. Together with the type that the system knows, the name says what
// it is. Everything else is not offered: utun (Tailscale, NetBird, WireGuard
// and TailSocks's own TUN), ipsec, ppp, tap and feth (ZeroTier), and also awdl,
// llw, ap and anpi, which Apple uses for itself. A hotspot and Internet
// Sharing have their address on a bridge.
//
// IP_BOUND_IF keeps the answers on the interface. So what comes in on another
// one, such as a VPN's, never finishes the TCP handshake. It does not limit
// what comes in, and UDP has no handshake. Therefore each datagram is asked on
// which interface it came in.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// KindOf returns what i is, or why it is not offered.
func KindOf(i Interface) (Kind, error) {
	b, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeInterface, i.Index)
	if err != nil {
		return "", fmt.Errorf("%s: %w: %w", i.Name, ErrNotLocal, err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeInterface, b)
	if err != nil {
		return "", fmt.Errorf("%s: %w: %w", i.Name, ErrNotLocal, err)
	}
	for _, m := range msgs {
		im, ok := m.(*route.InterfaceMessage)
		if !ok || im.Index != i.Index || im.Name != i.Name {
			continue
		}
		for _, sys := range im.Sys() {
			if metrics, ok := sys.(*route.InterfaceMetrics); ok {
				return kindOfMac(i.Name, metrics.Type)
			}
		}
	}
	return "", fmt.Errorf("%s: %w: the system does not say what it is", i.Name, ErrNotLocal)
}

func listenConfig(i Interface) net.ListenConfig {
	return net.ListenConfig{Control: func(network, _ string, c syscall.RawConn) error {
		proto, opt := unix.IPPROTO_IP, unix.IP_BOUND_IF
		if strings.HasSuffix(network, "6") {
			proto, opt = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
		}
		var err error
		if cerr := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), proto, opt, i.Index) }); cerr != nil {
			return cerr
		}
		return err
	}}
}

func listenUDP(ctx context.Context, i Interface, ip netip.Addr) (net.PacketConn, error) {
	lc := listenConfig(i)
	pc, err := lc.ListenPacket(ctx, udpNetwork(ip), netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		return nil, err
	}
	c := &arrivedOn{PacketConn: pc, index: i.Index}
	if ip.Is4() {
		p := ipv4.NewPacketConn(pc)
		err = p.SetControlMessage(ipv4.FlagInterface, true)
		c.read = func(b []byte) (int, int, net.Addr, error) {
			n, cm, from, err := p.ReadFrom(b)
			if cm == nil {
				return n, 0, from, err
			}
			return n, cm.IfIndex, from, err
		}
	} else {
		p := ipv6.NewPacketConn(pc)
		err = p.SetControlMessage(ipv6.FlagInterface, true)
		c.read = func(b []byte) (int, int, net.Addr, error) {
			n, cm, from, err := p.ReadFrom(b)
			if cm == nil {
				return n, 0, from, err
			}
			return n, cm.IfIndex, from, err
		}
	}
	if err != nil {
		pc.Close()
		return nil, err
	}
	return c, nil
}

// arrivedOn drops what came in on another interface than index.
type arrivedOn struct {
	net.PacketConn
	index int
	read  func(b []byte) (n, index int, from net.Addr, err error)
}

func (c *arrivedOn) ReadFrom(b []byte) (int, net.Addr, error) {
	for { // a read deadline also ends this
		n, index, from, err := c.read(b)
		if err != nil || index == c.index {
			return n, from, err
		}
	}
}

func checkClient(Interface, netip.Addr, func(Interface) (Kind, error)) error { return nil }

func checkUDP(func(Interface) (Kind, error)) error { return nil }
