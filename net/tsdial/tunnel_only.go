// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

// TailSocks desktop: with the kill switch of the TUN service on macOS and
// Windows, what tailscaled itself dials into the tunnel must not leave
// without it.
//
// The service's block lets out everything that tailscaled sends, since the
// system cannot tell its service traffic from the rest. Upstream dials "into
// the tunnel" with an ordinary socket and counts on the system's routes. One
// that is not there, or that belongs to another VPN, sent it out directly. On
// Linux the block refuses sockets without tailscaled's mark, so nothing here
// is used there.
//
// So such a socket gets two things before it connects: the tunnel's interface
// (IP_BOUND_IF, IP_UNICAST_IF) and the tunnel's own address as its source. If
// either is missing there is no connection. By the source address the block
// recognizes the socket and checks again:
//   - pf on macOS looks at every packet,
//   - the Windows Filtering Platform looks when a flow starts, not when a
//     route changes later. After that it depends on Windows' strong host
//     sends, which allow only the routes of the source address's interface.
//
// All of it applies only while ExitGuard.TunnelOnly is set and an exit node is
// selected or it is not known that none is. Before that, dials are upstream's,
// but they are kept track of and closed when an exit node is selected.
// docs/TUN.md has the list of tailscaled's sockets and what is left open.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"

	"tailscale.com/net/tsaddr"
)

// ErrTunnelOnly is in every refusal of this file.
var ErrTunnelOnly = errors.New("blocked by the exit node kill switch: this connection may only use the tunnel")

// tunnelIface is what a dial needs to know of the tunnel's interface. It is
// looked up for every dial: the number may change, also under the same name.
type tunnelIface struct {
	index int
	addrs []netip.Addr
}

// tunnelSystem is the system, or a stand-in in a test.
type tunnelSystem interface {
	// tunnel looks the tunnel's interface up. name is the Dialer's.
	tunnel(name string) (tunnelIface, error)
	// own returns the addresses of all of this computer's interfaces.
	own() ([]netip.Addr, error)
	// bind ties a socket that is not bound or connected yet to the interface.
	bind(c syscall.RawConn, v6 bool, index int) error
}

// defaultTunnelSystem is nil where the block needs no help. If TunnelOnly is
// set there anyway, dials are refused.
var defaultTunnelSystem tunnelSystem

func (d *Dialer) tunnelSystem() tunnelSystem {
	if d.tunnelSys != nil {
		return d.tunnelSys
	}
	return defaultTunnelSystem
}

// tunnelOnly reports whether this file has a say at all. Userspace networking
// has no kernel TUN to bind to.
func (d *Dialer) tunnelOnly() bool {
	return d.ExitGuard.Enabled() && d.ExitGuard.TunnelOnly && d.UseNetstackForIP == nil
}

// ownAddresses is own on both systems.
func ownAddresses() (out []netip.Addr, err error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	return ipsOf(addrs), nil
}

func ipsOf(addrs []net.Addr) (out []netip.Addr) {
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// source returns the tunnel's address to dial ip from: one of the same
// family, a Tailscale address if there is one, and never a link-local one.
func (t tunnelIface) source(ip netip.Addr) (src netip.Addr, ok bool) {
	for _, a := range t.addrs {
		if a.Is4() != ip.Is4() || !a.IsGlobalUnicast() {
			continue
		}
		if tsaddr.IsTailscaleIP(a) {
			return a, true
		}
		if !ok {
			src, ok = a, true
		}
	}
	return src, ok
}

// dialRouted is dialOneUser for an address that the network map leads into
// the tunnel.
func (d *Dialer) dialRouted(ctx context.Context, network string, ipp netip.AddrPort) (net.Conn, error) {
	g, ip := d.ExitGuard, ipp.Addr().Unmap()
	plain := func() (net.Conn, error) { return d.dialOneUserDirect(ctx, network, ipp) }
	if g.AllowsDial(ctx, ip) {
		return plain()
	}
	return d.dialForTunnel(ctx, network, ipp, plain, func() (net.Conn, error) {
		var into, known bool
		if routes := d.routes.Load(); routes != nil {
			into, known = routes.Lookup(ip)
		}
		switch {
		case into:
			return d.dialTunnel(ctx, network, ipp)
		case known:
			// A local network that the router was told to leave alone. The
			// routes are not asked again: they may have changed.
			c, err := d.SystemDial(ctx, network, ipp.String())
			if err != nil || g.refusalWithAllow(ip, isWithoutAllow(ctx)) != nil {
				// Virtual machines' networks are open without "allow LAN
				// access" too, so nothing would ever end this one.
				return c, err
			}
			return g.trackCtx(ctx, c, ip)
		}
		// The system has not been given the map's route yet, or not any
		// more. A direct connection is right only for an allowed local
		// network, and only if no device or subnet router has the address.
		if in, mapKnown := g.whose(ip); in || !mapKnown || tsaddr.IsTailscaleIP(ip) {
			return nil, fmt.Errorf("%w: the system was not given a route to %v yet", ErrTunnelOnly, ip)
		}
		if err := g.checkDirectCtx(ctx, ip); err != nil {
			return nil, err
		}
		c, err := d.SystemDial(ctx, network, ipp.String())
		if err != nil {
			return nil, err
		}
		return g.trackCtx(ctx, c, ip)
	})
}

// dialPeer is the last step of dialPeerAPI. A peer is always in the tunnel,
// whatever the routes say.
func (d *Dialer) dialPeer(ctx context.Context, network, addr string, ipp netip.AddrPort) (net.Conn, error) {
	plain := func() (net.Conn, error) {
		return d.getPeerDialer().DialContext(ctx, network, addr)
	}
	if !d.tunnelOnly() {
		return plain()
	}
	return d.dialForTunnel(ctx, network, ipp, plain, func() (net.Conn, error) {
		return d.dialTunnel(ctx, network, ipp)
	})
}

// dialForTunnel dials something that is meant for the tunnel: with enforced
// while an exit node is selected, otherwise with plain, as upstream does.
// This computer itself is not in the tunnel.
func (d *Dialer) dialForTunnel(ctx context.Context, network string, ipp netip.AddrPort, plain, enforced func() (net.Conn, error)) (net.Conn, error) {
	g, ip := d.ExitGuard, ipp.Addr().Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() {
		return plain()
	}
	var own []netip.Addr
	var err error
	sys := d.tunnelSystem()
	if sys != nil {
		own, err = sys.own()
	}
	isOwn := slices.Contains(own, ip.WithZone(""))
	if !g.Enforcing() {
		c, err := plain()
		if err != nil || isOwn {
			return c, err
		}
		return g.trackUnbound(c, ip)
	}
	if sys == nil {
		return nil, fmt.Errorf("%w: not supported on this system", ErrTunnelOnly)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: this computer's addresses cannot be read: %w", ErrTunnelOnly, err)
	}
	if isOwn {
		// From the address to itself. If it is taken away before the socket
		// is bound, there is no connection, and not one to somebody else.
		nd := *d.getPeerDialer()
		nd.LocalAddr = localAddr(network, ip)
		return nd.DialContext(ctx, network, netip.AddrPortFrom(ip, ipp.Port()).String())
	}
	return enforced()
}

func localAddr(network string, ip netip.Addr) net.Addr {
	if strings.HasPrefix(network, "udp") {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0))
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 0))
}

// dialTunnel dials ipp with a socket of the tunnel, or not at all.
func (d *Dialer) dialTunnel(ctx context.Context, network string, ipp netip.AddrPort) (net.Conn, error) {
	// Without this, an IPv4 address inside an IPv6 one could get the option
	// of the wrong family.
	ip := ipp.Addr().Unmap()
	nd, err := d.tunnelDialer(network, ip)
	if err != nil {
		return nil, err
	}
	return nd.DialContext(ctx, network, netip.AddrPortFrom(ip, ipp.Port()).String())
}

// tunnelDialer returns the dialer for one connection to ip.
func (d *Dialer) tunnelDialer(network string, ip netip.Addr) (*net.Dialer, error) {
	sys := d.tunnelSystem()
	if sys == nil {
		return nil, fmt.Errorf("%w: not supported on this system", ErrTunnelOnly)
	}
	name := d.TUNName()
	t, err := sys.tunnel(name)
	if err == nil && (t.index <= 0 || len(t.addrs) == 0) {
		err = errors.New("it has no number or no address")
	}
	if err != nil {
		err = fmt.Errorf("%w, and its interface %q cannot be used: %w", ErrTunnelOnly, name, err)
	}
	if f := d.ExitGuard.OnTunnel; f != nil {
		f(err)
	}
	if err != nil {
		return nil, err
	}
	src, ok := t.source(ip)
	if !ok {
		return nil, fmt.Errorf("%w, and it has no address to reach %v from", ErrTunnelOnly, ip)
	}
	nd := *d.getPeerDialer()
	nd.ControlContext = nil // it would replace Control
	nd.LocalAddr = localAddr(network, src)
	// Control runs after the socket is made and before it is bound to src.
	nd.Control = func(_, _ string, c syscall.RawConn) error {
		if err := sys.bind(c, ip.Is6(), t.index); err != nil {
			return fmt.Errorf("%w, and the socket cannot be bound to its interface %q: %w", ErrTunnelOnly, name, err)
		}
		// The number may have passed to another interface in between.
		now, err := sys.tunnel(name)
		if err != nil || now.index != t.index || !slices.Contains(now.addrs, src) {
			return fmt.Errorf("%w, and its interface %q has just changed (%v)", ErrTunnelOnly, name, err)
		}
		return nil
	}
	return &nd, nil
}

// trackUnbound is trackCtx for a connection that is meant for the tunnel and
// was opened without dialTunnel, while no exit node was selected. Once one
// is, it must not go on.
func (g *ExitGuard) trackUnbound(c net.Conn, ip netip.Addr) (net.Conn, error) {
	dc := &directConn{Conn: c, g: g, ip: ip, unbound: true}
	g.mu.Lock()
	if g.direct == nil {
		g.direct = make(map[*directConn]struct{})
	}
	g.direct[dc] = struct{}{}
	g.mu.Unlock()
	// As in trackCtx: SetPrefs changes the state before it looks at the
	// connections, so one of the two sees the other.
	if g.Enforcing() {
		g.mu.Lock()
		delete(g.direct, dc)
		g.mu.Unlock()
		dc.abort()
		return nil, fmt.Errorf("%w: an exit node was selected while it was opened", ErrTunnelOnly)
	}
	if pc, ok := c.(net.PacketConn); ok {
		return directPacketConn{dc, pc}, nil
	}
	return dc, nil
}

// refused reports whether dc may no longer go on.
func (dc *directConn) refused() bool {
	if dc.unbound {
		return dc.g.Enforcing()
	}
	return dc.g.refusalWithAllow(dc.ip, dc.withoutAllow) != nil
}
