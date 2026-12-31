// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

// TailSocks: the networks that the person lets be dialed directly although the
// exit node kill switch is on, such as the one of another VPN; see ExitGuard.
//
// Such an address is dialed on the device's own network also while the exit
// node could carry it, and after the exit node is lost. The tailnet comes
// first, whatever the list says: a device's address and what a subnet route
// leads to are never dialed directly because of it, also while the device or
// the router cannot be reached. As long as the network map is not known,
// nobody can tell, and the list permits nothing.
//
// Only UserDial and the DNS forwarder's UDP and TCP use the list. DNS over
// HTTPS and the peerAPI do not (see WithoutAllow), and neither does a kernel
// TUN, where the OS picks the way.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
)

// ErrExitGuardNoMap is the refusal of a dial to an address in Allow while it
// is not known yet which addresses belong to the tailnet.
var ErrExitGuardNoMap = errors.New("blocked by the exit node kill switch: this address is in an allowed network, but the tailnet's addresses are not known yet, and it may be one of them")

// SetTailnet gives the guard the network map's view of whose an address is:
// in is whether a tailnet device has it or a subnet route leads there, also
// while neither can be reached. An exit node's default route does not count.
// known is whether that can be told yet. Until it is called, it cannot.
func (g *ExitGuard) SetTailnet(tailnet func(netip.Addr) (in, known bool)) {
	if g != nil {
		g.tailnet.Store(&tailnet)
	}
}

// TailnetChanged says that what SetTailnet's function answers may have
// changed: what Allow let through may belong to the tailnet now.
func (g *ExitGuard) TailnetChanged() {
	if g.Enabled() && len(g.allowList()) > 0 {
		g.closeRefused()
	}
}

type withoutAllowKey struct{}

// WithoutAllow returns a context for dials that Allow does not change: they
// take the exit node or are refused, as with an empty list.
func WithoutAllow(ctx context.Context) context.Context {
	return context.WithValue(ctx, withoutAllowKey{}, true)
}

func isWithoutAllow(ctx context.Context) bool { return ctx.Value(withoutAllowKey{}) != nil }

// listed reports whether ip is in Allow. That alone permits nothing.
func (g *ExitGuard) listed(ip netip.Addr) bool {
	if !g.Enabled() {
		return false
	}
	allow := g.allowList()
	if len(allow) == 0 {
		return false
	}
	ip = ip.Unmap().WithZone("") // a prefix contains no address with a zone
	return slices.ContainsFunc(allow, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// whose asks SetTailnet's function.
func (g *ExitGuard) whose(ip netip.Addr) (in, known bool) {
	f := g.tailnet.Load()
	if f == nil {
		return false, false
	}
	return (*f)(ip.Unmap().WithZone(""))
}

// allows reports whether ip is dialed directly because of Allow.
func (g *ExitGuard) allows(ip netip.Addr) bool {
	if !g.listed(ip) {
		return false
	}
	in, known := g.whose(ip)
	return known && !in
}

// AllowsDial reports whether a dial to ip with ctx is made directly because of
// Allow.
func (g *ExitGuard) AllowsDial(ctx context.Context, ip netip.Addr) bool {
	return !isWithoutAllow(ctx) && g.allows(ip)
}

// refusalWithAllow is refusal with Allow, which only turns a refusal into
// permission, never the other way.
func (g *ExitGuard) refusalWithAllow(ip netip.Addr, withoutAllow bool) error {
	err := g.refusal(ip)
	if err == nil || withoutAllow || !g.listed(ip) {
		return err
	}
	switch in, known := g.whose(ip); {
	case !known:
		return ErrExitGuardNoMap
	case in:
		return err
	}
	return nil
}

// checkDirectCtx is checkDirect with Allow, for a dial with ctx.
func (g *ExitGuard) checkDirectCtx(ctx context.Context, ip netip.Addr) error {
	if !g.Enabled() {
		return nil
	}
	err := g.refusalWithAllow(ip, isWithoutAllow(ctx))
	if err == ErrExitGuard || err == ErrExitGuardNoMap && g.Enforcing() {
		g.block()
	}
	return err
}

// Track is trackCtx for a connection whose dial had no such context.
func (g *ExitGuard) Track(c net.Conn, ip netip.Addr) (net.Conn, error) {
	return g.trackCtx(context.Background(), c, ip)
}

// allowResolverDial is guardedResolver's dial function. The guard's resolvers
// in Allow are asked directly if host is a public name, the others through the
// exit node. Without its route only the former are asked, if there are any.
func (d *Dialer) allowResolverDial(host string) func(ctx context.Context, network, address string) (net.Conn, error) {
	g := d.ExitGuard
	if servers := g.allowedResolvers(host); len(servers) > 0 && !g.ExitRouteUp() {
		return resolverDial(servers, g.block, d.dialOneUser)
	}
	resolvers := g.resolvers()
	if g.IsPublicName(host) {
		return resolverDial(resolvers, g.block, d.dialOneUser)
	}
	return resolverDial(resolvers, g.block, func(ctx context.Context, network string, ipp netip.AddrPort) (net.Conn, error) {
		return d.dialOneUser(WithoutAllow(ctx), network, ipp)
	})
}

// IsPublicName reports whether name is certainly a public one; see
// SetPublicName.
func (g *ExitGuard) IsPublicName(name string) bool {
	if !g.Enabled() {
		return false
	}
	f := g.publicName.Load()
	return f != nil && (*f)(name)
}

// allowedResolvers are the Resolvers that are asked for host directly because
// they are in Allow. A name that may belong to the tailnet is never asked so.
func (g *ExitGuard) allowedResolvers(host string) (out []netip.AddrPort) {
	if !g.Enabled() || len(g.allowList()) == 0 || !g.IsPublicName(host) {
		return nil
	}
	for _, ipp := range g.resolvers() {
		if g.allows(ipp.Addr()) {
			out = append(out, ipp)
		}
	}
	return out
}
