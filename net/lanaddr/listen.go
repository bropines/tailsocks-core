// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package lanaddr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// Listen opens a TCP port at ip, which is on i, for what comes in on i. How
// that is limited is in the file of each system.
func Listen(ctx context.Context, i Interface, ip netip.Addr, port uint16) (net.Listener, error) {
	if err := CheckAddr(ip); err != nil {
		return nil, err
	}
	network := "tcp6" // not also IPv4
	if ip.Is4() {
		network = "tcp4"
	}
	lc := listenConfig(i)
	return lc.Listen(ctx, network, netip.AddrPortFrom(ip, port).String())
}

// ListenUDP is Listen for UDP, at a port that the system chooses. It is an
// error if it cannot be limited to i.
func ListenUDP(ctx context.Context, i Interface, ip netip.Addr, kindOf func(Interface) (Kind, error)) (net.PacketConn, error) {
	if err := CheckAddr(ip); err != nil {
		return nil, err
	}
	if err := checkUDP(kindOf); err != nil {
		return nil, err
	}
	return listenUDP(ctx, i, ip)
}

// Errors of CheckClient.
var (
	errFromHere    = errors.New("it comes from this computer itself. Its programs use 127.0.0.1, and what a tailnet's devices send through a tailscaled here looks the same")
	errFromTailnet = errors.New("its address is from a tailnet's range")
)

// CheckClient returns why a client at ip, whose connection came to an address
// of i, is not one of the local network, or nil.
//
// Whatever tailscaled passes on by itself comes from an address of this
// computer: for a subnet with that address, an exit node, an app connector,
// Serve and Funnel, also in the daemon of another account or program. That is
// what this refuses. What the system itself passes on from a tailnet comes in
// on another interface, and the socket is bound to i.
func CheckClient(ifaces []Interface, i Interface, ip netip.Addr, kindOf func(Interface) (Kind, error)) error {
	switch {
	case Owns(ifaces, ip):
		return errFromHere
	case IsTailnet(ip):
		return errFromTailnet
	}
	if err := checkClient(i, ip.Unmap(), kindOf); err != nil {
		return fmt.Errorf("the way back to it is not certain: %w", err)
	}
	return nil
}
