// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

// TailSocks: what the exit node kill switch (net/tsdial/exit_guard.go) needs
// to know from the backend.

import (
	"net/netip"
	"slices"
	"strings"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
)

// prefsSelectExitNode reports whether p selects an exit node, whether or not
// it resolves to a peer: the condition under which the route manager
// blackholes the internet, and an automatic choice still to be made.
func prefsSelectExitNode(p ipn.PrefsView) bool {
	return p.Valid() && (!p.ExitNodeID().IsZero() || p.ExitNodeIP().IsValid() || p.AutoExitNode().IsSet())
}

// updateExitGuardLocked passes the selection in p on. b.mu must be held.
func (b *LocalBackend) updateExitGuardLocked(p ipn.PrefsView) {
	if b.dialer == nil || b.idleWithoutProfileLocked() {
		return
	}
	b.dialer.ExitGuard.SetPrefs(prefsSelectExitNode(p), p.Valid() && p.ExitNodeAllowLANAccess())
}

// idleWithoutProfileLocked reports whether the empty profile says nothing
// about what the person selected. On Windows tailscaled switches to it when
// the last client leaves without Unattended, and starts with it. The guard
// then keeps its state, which at start is "unknown" and refuses. b.mu must be
// held.
func (b *LocalBackend) idleWithoutProfileLocked() bool {
	return envknob.GOOS() == "windows" && b.currentUser == nil && b.pm.CurrentProfile().ID() == ""
}

// exitGuardPrefsEdited tells the guard that a client set the exit node.
func (b *LocalBackend) exitGuardPrefsEdited(mp *ipn.MaskedPrefs, p ipn.PrefsView) {
	if b.dialer == nil || !(mp.ExitNodeIDSet || mp.ExitNodeIPSet || mp.AutoExitNodeSet) {
		return
	}
	b.dialer.ExitGuard.PrefsEdited(prefsSelectExitNode(p))
}

// RoutedByTailscale reports whether ip is reached through Tailscale: a peer,
// this node, a subnet route or an exit node.
func (b *LocalBackend) RoutedByTailscale(ip netip.Addr) bool {
	if ip == tsaddr.TailscaleServiceIP() || ip == tsaddr.TailscaleServiceIPv6() {
		return true
	}
	_, ok := b.PeerForIP(ip)
	return ok
}

// TailnetAddr reports whether ip belongs to the tailnet: to a device in the
// network map, or to a subnet that one of them routes and this node accepts,
// also while that device is expired or otherwise unreachable. Default routes
// do not count. known is false as long as the network map, or whether subnet
// routes are accepted, is not known.
func (b *LocalBackend) TailnetAddr(ip netip.Addr) (in, known bool) {
	if ip == tsaddr.TailscaleServiceIP() || ip == tsaddr.TailscaleServiceIPv6() {
		return true, true
	}
	nb := b.currentNode()
	nb.mu.Lock()
	defer nb.mu.Unlock()
	acceptRoutes, ok := nb.acceptRoutes.Get()
	if nb.netMap == nil || !ok {
		return false, false
	}
	if _, ok := nb.nodeByAddr[ip]; ok {
		return true, true
	}
	if pfx, _, ok := nb.routeMgr.Outbound().LookupPrefixLPM(netip.PrefixFrom(ip, ip.BitLen())); ok && pfx.Bits() > 0 {
		return true, true
	}
	// The route manager leaves out peers that cannot be reached.
	for _, p := range nb.peers {
		for _, pfx := range p.AllowedIPs().All() {
			single := pfx.IsSingleIP() && tsaddr.IsTailscaleIP(pfx.Addr())
			if pfx.Bits() > 0 && (acceptRoutes || single) && pfx.Contains(ip) {
				return true, true
			}
		}
	}
	return false, true
}

// ExitPath returns the peers that carry the default routes, which dials of
// internet addresses follow.
func (b *LocalBackend) ExitPath() (path tsdial.ExitPath) {
	out := b.currentNode().routeMgr.Outbound()
	for i, pfx := range tsaddr.ExitRoutes() {
		if pr, ok := out.Get(pfx); ok && pr != nil {
			path[i] = pr.Key
		}
	}
	return path
}

// privateTLDs end names that mean something only on a local network.
var privateTLDs = []string{"local", "localhost", "lan", "home", "internal", "arpa"}

// PublicDNSName reports whether name is certainly a public one, so that asking
// a public resolver tells it nothing about the tailnet or the local network:
// not a MagicDNS name, not under a split-DNS or search domain, not a reverse
// lookup. Without a network map those domains are not known, and nothing is.
func (b *LocalBackend) PublicDNSName(name string) bool {
	nm := b.currentNode().NetMap()
	if nm == nil {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	under := func(domain string) bool {
		domain = strings.ToLower(strings.Trim(domain, "."))
		return domain != "" && (name == domain || strings.HasSuffix(name, "."+domain))
	}
	if !strings.Contains(name, ".") || under("ts.net") || under(nm.MagicDNSSuffix()) {
		return false
	}
	if slices.ContainsFunc(privateTLDs, under) || slices.ContainsFunc(nm.DNS.Domains, under) {
		return false
	}
	for domain := range nm.DNS.Routes {
		if under(domain) {
			return false
		}
	}
	return true
}

// ExitRouteUp reports whether a peer carries a default route: the selected
// exit node is in the network map, with a valid key.
func (b *LocalBackend) ExitRouteUp() bool {
	out := b.currentNode().routeMgr.Outbound()
	for _, pfx := range tsaddr.ExitRoutes() {
		if pr, ok := out.Get(pfx); ok && pr != nil {
			return true
		}
	}
	return false
}
