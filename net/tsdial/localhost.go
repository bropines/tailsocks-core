// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import (
	"net/netip"
	"strings"
)

// TailSocks: localhost is this device, always (RFC 6761, section 6.3), and
// nobody is asked for it.
//
// Upstream, UserDial looks every name up among the tailnet's devices first. A
// device that is called localhost, which is not up to this one, got what a
// local app had sent through the proxies to its own device. Such a device is
// still reached by its full name or its address.
//
// With the exit node kill switch the Go resolver then looked the name up. It
// knows localhost only from the hosts file, where Windows has no entry for it
// by default, and asked the DNS servers, which the switch stops.
//
// A proxy open beyond the device still refuses it (cmd/tailscaled
// proxy_guard.go).

// resolveLocalhost returns this device's own addresses with addr's port if
// addr's host is localhost, the ones network can be dialed on and IPv4 first.
// It returns nil for any other host, *.localhost included.
func resolveLocalhost(network, addr string) []netip.AddrPort {
	host, port, err := splitHostPort(addr)
	if err != nil || !strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return nil
	}
	v4 := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)
	v6 := netip.AddrPortFrom(netip.IPv6Loopback(), port)
	switch ipNetOfNetwork(network) {
	case "ip4":
		return []netip.AddrPort{v4}
	case "ip6":
		return []netip.AddrPort{v6}
	}
	return []netip.AddrPort{v4, v6}
}
