// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

// TailSocks Desktop: what the policy of desktop_reach.go says about the
// proxies at addresses of the local network, see lan_proxy.go.

import (
	"errors"
	"net/netip"
	"slices"
	"sync"

	"tailscale.com/health"
	"tailscale.com/net/lanaddr"
	"tailscale.com/types/ipproto"
	"tailscale.com/wgengine/netstack"
)

// guardHost closes the ports of all accounts' proxies, and their UDP ports,
// also at the addresses of this computer itself. There the proxies refuse what
// comes from this computer as well, but it should not even connect to them.
// Every account's daemon does this, whether its own proxies are open or not.
//
// A daemon with a TUN does not have the policy, and the proxies' own check
// must do there (lanaddr.CheckClient).
func guardHost(ns *netstack.Impl, a *loopbackAllow, ht *health.Tracker) {
	ns.GuardHost(func(proto ipproto.Proto, dst netip.AddrPort) bool {
		return a.refusesHost(proto, dst, lanaddr.Read)
	})
	known := func() error {
		if p := a.current(); p.failsafe != "" {
			return errors.New(p.failsafe)
		}
		return nil
	}
	proxyPolicyKnown.Store(&known)
	closed := a.closedOrUnknown
	proxyClosed.Store(&closed)
	route := ns.RouteTo
	proxyRoute.Store(&route)
	proxyHealth.Store(ht)
}

// closedOrUnknown returns which ports are closed by name, in either mode. As
// long as that is not known, it is all of them. The folder of the UDP ports is
// only read if it matters: this is asked for each flow to another network.
func (a *loopbackAllow) closedOrUnknown() func(proto ipproto.Proto, port uint16) bool {
	p := a.current()
	relays := sync.OnceValues(a.relays.closedPorts)
	return func(proto ipproto.Proto, port uint16) bool {
		if p.failsafe != "" || slices.Contains(p.closed, reachPort{proto, port}) {
			return true
		}
		if proto != ipproto.UDP {
			return false
		}
		ports, err := relays()
		return err != nil || ports[port]
	}
}

// refusesHost reports whether a peer must not reach dst, which is not one of
// the node's addresses. The addresses are only read for a closed port.
func (a *loopbackAllow) refusesHost(proto ipproto.Proto, dst netip.AddrPort, read func() ([]lanaddr.Interface, error)) bool {
	if !a.closedOrUnknown()(proto, dst.Port()) {
		return false
	}
	ifaces, err := read()
	return err != nil || lanaddr.Owns(ifaces, dst.Addr())
}
