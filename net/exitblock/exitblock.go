// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

// Package exitblock keeps unreachable default routes under an exit node's.
//
// TailSocks's Root Mode sends the device's traffic to a kernel TUN through
// the daemon's routing table. When the interface goes away its routes go with
// it, the lookup falls through to the platform's own tables, and traffic
// leaves directly. These routes have no interface, so they stay, and a metric
// worse than any route the router writes, so they decide only once the exit
// node's default is gone. More specific routes, the throw routes for the
// local network among them, win over both as before.
package exitblock

import (
	"errors"
	"net"
	"syscall"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
)

const (
	// Table is the router's table, tailscaleRouteTable in wgengine/router/osrouter.
	Table = 52
	// Metric must equal RootRouting.KILL_SWITCH_METRIC in the app, whose
	// cleanup removes these routes by it.
	Metric = 2000000000
)

func route(v6 bool) *netlink.Route {
	dst := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	if v6 {
		dst = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	}
	return &netlink.Route{Dst: dst, Table: Table, Type: unix.RTN_UNREACHABLE, Priority: Metric}
}

// Set installs the routes, or removes them; either is fine to repeat. Both
// families are tried, and their errors kept apart: a device may have no IPv6.
func Set(on bool) (errV4, errV6 error) {
	apply := func(v6 bool) error {
		if on {
			return netlink.RouteReplace(route(v6))
		}
		err := netlink.RouteDel(route(v6))
		if errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.ENOENT) {
			return nil // not there
		}
		return err
	}
	return apply(false), apply(true)
}
