// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

// TailSocks: the exit node kill switch.
//
// In userspace networking a destination no peer routes is dialed on the
// device's own network. That is right without an exit node, and a leak with
// one: when the selected exit node has left the network map, when its key has
// expired, and while the map or its routes are not there yet, the route
// manager blackholes the internet in the OS route set only. A proxy dial and
// the DNS forwarder never consult that set, so they went out directly.
//
// An ExitGuard refuses those dials. It exists only while the person turned
// the switch on (TS_EXIT_GUARD, cmd/tailscaled/exit_guard.go). A nil
// *ExitGuard is the switch turned off: every method allows, and the dialer
// and the forwarder do exactly what upstream does.
//
// What it covers is what is dialed for the user: UserDial (the SOCKS5 and
// HTTP proxies, and through them the hev TUN engine), the DNS forwarder's
// upstreams and the peerAPI. The daemon's own traffic to control, DERP and
// WireGuard peers does not pass here and must not: without it an exit node
// could never come back.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/net/tsaddr"
	"tailscale.com/types/nettype"
)

// ErrExitGuard is the refusal of a dial the exit node kill switch stopped.
var ErrExitGuard = errors.New("blocked by the exit node kill switch: there is no route through the selected exit node")

// ErrExitGuardTailnet is the refusal of a dial to a tailnet address that no
// device in the network map has.
var ErrExitGuardTailnet = errors.New("blocked by the exit node kill switch: no device in the tailnet has this address")

const (
	exitUnknown  = iota // the prefs are not loaded yet; treated as selected
	exitNone            // no exit node is selected
	exitSelected        // an exit node is selected, reachable or not
)

// ExitGuardConfig holds the ExitGuard settings that may be updated at runtime.
type ExitGuardConfig struct {
	Allow      []netip.Prefix
	AllowCGNAT bool
	DirectDNS  bool
	Resolvers  []netip.AddrPort
}

// ExitGuard decides whether a destination may be dialed outside Tailscale.
// Its zero value is enabled and knows nothing yet, and so refuses. All methods
// are safe for concurrent use; the hot-path checks take no locks, so they can
// be made from any dial.
type ExitGuard struct {
	// AllowCGNAT lets 100.64.0.0/10 addresses that no peer has be dialed
	// directly: another network uses that range. Set before use.
	AllowCGNAT bool

	// Allow is the networks that are dialed directly; see exit_allow.go. Set
	// before use.
	Allow []netip.Prefix

	// Resolvers are asked, through the exit node, for the names a proxy
	// client uses when the exit node serves no DNS. Set before use.
	Resolvers []netip.AddrPort

	// DirectDNS lets a public name be asked on the device's own network after
	// the exit node's way failed. It never lets a connection through. Set
	// before use; see MayAskDirectly.
	DirectDNS bool

	// OnDirectDNS, if non-nil, is called for each such question. It must not
	// block. Set before use.
	OnDirectDNS func()

	// OnBlock, if non-nil, is called for every refusal that is due to the
	// exit node. It must not block. Set before use.
	OnBlock func()

	// OnClose, if non-nil, is called with the number of direct connections
	// that were closed because they may no longer be made. It must not block.
	// Set before use.
	OnClose func(n int)

	// OnState, if non-nil, is called when Enforcing may have changed after
	// the prefs became known. It must not block. Set before use.
	OnState func()

	// Gate, if non-nil, is called with what SetPrefs got, before anything
	// uses those prefs: whether an exit node is selected and whether the
	// local network stays reachable beside it. Unlike the others it may
	// block, and the backend waits for it. Set before use. TailSocks
	// desktop; see cmd/tailscaled/exit_gate.go.
	Gate func(selected, allowLAN bool)

	// TunnelOnly keeps what is dialed into a kernel TUN inside it; see
	// tunnel_only.go. Set before use. TailSocks desktop.
	TunnelOnly bool

	// OnTunnel, if non-nil, is called at each such dial: with the reason if
	// the TUN's interface cannot be used, and with nil if it can. It must not
	// block. Set before use.
	OnTunnel func(error)

	// SearchDomains lets Go add the system's search domains to a public name
	// also where the longer name may be asked directly; see
	// lookupWithFallback. Off, the default, they are not added there. Set
	// before use. Only the desktop app has an option that sets it.
	SearchDomains bool

	// BeforeRoutes lets a dial that a kernel TUN should carry go out directly
	// while the system was not given its route; see dialOneUser. It changes
	// nothing about TunnelOnly, which is asked first. Set before use.
	// TailSocks desktop.
	BeforeRoutes bool

	// disabled turns the guard into a zero-overhead no-op when true. Its zero
	// value is false (enabled) so directly constructed guards keep working.
	disabled atomic.Bool
	// cfg holds runtime-updated config snapshots. When nil, the exported Allow,
	// AllowCGNAT, DirectDNS, and Resolvers fields are read directly.
	cfg   atomic.Pointer[ExitGuardConfig]
	cfgMu sync.Mutex

	state    atomic.Int32
	allowLAN atomic.Bool
	// pending: the app has an exit node selected that the daemon's prefs may
	// not carry yet; see ExpectExitNode.
	pending atomic.Bool

	routed      atomic.Pointer[func(netip.Addr) bool]
	exitRouteUp atomic.Pointer[func() bool]
	publicName  atomic.Pointer[func(string) bool]
	tailnet     atomic.Pointer[func(netip.Addr) (in, known bool)]

	mu     sync.Mutex
	direct map[*directConn]struct{} // see Track
}

// Enabled reports whether the kill switch is active. A nil or disabled guard
// behaves identically to the switch being turned off.
func (g *ExitGuard) Enabled() bool {
	return g != nil && !g.disabled.Load()
}

// SetEnabled turns the kill switch on or off at runtime. When transitioning on,
// any tracked direct connections that violate the current policy are closed.
// OnState is invoked whenever the enabled state changes.
func (g *ExitGuard) SetEnabled(on bool) {
	if g == nil {
		return
	}
	wasDisabled := g.disabled.Swap(!on)
	if wasDisabled == !on {
		return
	}
	if on {
		g.closeRefused()
	}
	if g.OnState != nil {
		g.OnState()
	}
}

func (g *ExitGuard) configSnapshot() ExitGuardConfig {
	if c := g.cfg.Load(); c != nil {
		return ExitGuardConfig{
			Allow:      slices.Clone(c.Allow),
			AllowCGNAT: c.AllowCGNAT,
			DirectDNS:  c.DirectDNS,
			Resolvers:  slices.Clone(c.Resolvers),
		}
	}
	return ExitGuardConfig{
		Allow:      slices.Clone(g.Allow),
		AllowCGNAT: g.AllowCGNAT,
		DirectDNS:  g.DirectDNS,
		Resolvers:  slices.Clone(g.Resolvers),
	}
}

// Config returns a snapshot copy of g's current runtime configuration.
func (g *ExitGuard) Config() ExitGuardConfig {
	if g == nil {
		return ExitGuardConfig{}
	}
	return g.configSnapshot()
}

// SetConfig atomically replaces g's runtime configuration. If g is enabled,
// any tracked direct connections that are no longer allowed are closed.
func (g *ExitGuard) SetConfig(c ExitGuardConfig) {
	if g == nil {
		return
	}
	next := &ExitGuardConfig{
		Allow:      slices.Clone(c.Allow),
		AllowCGNAT: c.AllowCGNAT,
		DirectDNS:  c.DirectDNS,
		Resolvers:  slices.Clone(c.Resolvers),
	}
	g.cfgMu.Lock()
	g.cfg.Store(next)
	g.cfgMu.Unlock()
	if g.Enabled() {
		g.closeRefused()
	}
}

// UpdateConfig atomically reads, modifies via fn, and stores g's runtime
// configuration. If g is enabled, any tracked direct connections that are no
// longer allowed are closed.
func (g *ExitGuard) UpdateConfig(fn func(*ExitGuardConfig)) {
	if g == nil || fn == nil {
		return
	}
	g.cfgMu.Lock()
	next := g.configSnapshot()
	fn(&next)
	next.Allow = slices.Clone(next.Allow)
	next.Resolvers = slices.Clone(next.Resolvers)
	g.cfg.Store(&next)
	g.cfgMu.Unlock()
	if g.Enabled() {
		g.closeRefused()
	}
}

func (g *ExitGuard) allowList() []netip.Prefix {
	if c := g.cfg.Load(); c != nil {
		return c.Allow
	}
	return g.Allow
}

func (g *ExitGuard) allowCGNAT() bool {
	if c := g.cfg.Load(); c != nil {
		return c.AllowCGNAT
	}
	return g.AllowCGNAT
}

func (g *ExitGuard) directDNS() bool {
	if c := g.cfg.Load(); c != nil {
		return c.DirectDNS
	}
	return g.DirectDNS
}

func (g *ExitGuard) resolvers() []netip.AddrPort {
	if c := g.cfg.Load(); c != nil {
		return c.Resolvers
	}
	return g.Resolvers
}

// ExpectExitNode says that the app has an exit node selected which it will
// hand over once the daemon answers. Until it does (PrefsEdited), or until the
// daemon's own prefs name an exit node, the guard treats one as selected. An
// exit node picked while disconnected would otherwise leak until then.
func (g *ExitGuard) ExpectExitNode() {
	if g != nil {
		g.pending.Store(true)
	}
}

// PrefsEdited says that a client just set the exit node pref, to anything.
// It is called before the SetPrefs that carries the new value, if any.
func (g *ExitGuard) PrefsEdited(selected bool) {
	if g == nil {
		return
	}
	g.pending.Store(false)
	if !selected {
		// An edit that changes nothing is not followed by a SetPrefs.
		g.setState(exitNone)
	}
}

// SetPrefs records whether the prefs select an exit node, reachable or not,
// and whether they allow the local network beside it.
func (g *ExitGuard) SetPrefs(selected, allowLAN bool) {
	if g == nil {
		return
	}
	if g.Enabled() && g.Gate != nil {
		g.Gate(selected || g.pending.Load(), allowLAN)
	}
	g.allowLAN.Store(allowLAN)
	switch {
	case selected:
		g.pending.Store(false)
		g.setState(exitSelected)
	case g.pending.Load():
		g.setState(exitSelected)
	default:
		g.setState(exitNone)
	}
	if g.Enabled() {
		g.closeRefused()
	}
}

func (g *ExitGuard) setState(s int32) {
	if g.state.Swap(s) != s && g.Enabled() && g.OnState != nil {
		g.OnState()
	}
}

// SetRoutes gives the guard the network map's view: whether an address is
// reached through Tailscale, and whether the exit node's default route is
// there. Until it is called, nothing is.
func (g *ExitGuard) SetRoutes(routed func(netip.Addr) bool, exitRouteUp func() bool) {
	if g == nil {
		return
	}
	g.routed.Store(&routed)
	g.exitRouteUp.Store(&exitRouteUp)
}

// SetPublicName gives the guard the network map's view of names: whether one
// belongs to neither the tailnet nor a split-DNS domain. Until it is called,
// none does.
func (g *ExitGuard) SetPublicName(public func(name string) bool) {
	if g != nil {
		g.publicName.Store(&public)
	}
}

// MayAskDirectly reports whether name may be asked on the device's own
// network, once every way through the exit node has failed. Never at the same
// time: the name would be out before the exit node had a chance to answer.
func (g *ExitGuard) MayAskDirectly(name string) bool {
	if !g.Enforcing() || !g.directDNS() {
		return false
	}
	f := g.publicName.Load()
	return f != nil && (*f)(name)
}

// AskingDirectly reports such a question. It carries no name on purpose.
func (g *ExitGuard) AskingDirectly() {
	if g.Enabled() && g.OnDirectDNS != nil {
		g.OnDirectDNS()
	}
}

// DirectResolvers are the servers such a question may go to: none inside the
// tailnet's ranges, which lead nowhere outside Tailscale or to a stranger.
func (g *ExitGuard) DirectResolvers() (out []netip.AddrPort) {
	if !g.Enabled() {
		return nil
	}
	for _, ipp := range g.resolvers() {
		if !tsaddr.IsTailscaleIP(ipp.Addr().Unmap()) {
			out = append(out, ipp)
		}
	}
	return out
}

// Enforcing reports whether traffic must leave through an exit node: one is
// selected, or it is not known yet that none is.
func (g *ExitGuard) Enforcing() bool {
	return g.Enabled() && g.state.Load() != exitNone
}

// ExitRouteUp reports whether the selected exit node's route is there.
func (g *ExitGuard) ExitRouteUp() bool {
	if !g.Enabled() {
		return false
	}
	f := g.exitRouteUp.Load()
	return f != nil && (*f)()
}

// CheckDial reports whether ip may be dialed: nil when it is reached through
// Tailscale or may be dialed directly, the refusal otherwise.
func (g *ExitGuard) CheckDial(ip netip.Addr) error {
	if !g.Enabled() {
		return nil
	}
	if g.isRouted(ip) {
		return nil
	}
	return g.checkDirectCtx(context.Background(), ip)
}

// checkDirect reports whether ip may be dialed outside Tailscale. It does not
// ask for a route: the caller has already found none, and a route that shows
// up in between must not turn into permission for a direct dial.
func (g *ExitGuard) checkDirect(ip netip.Addr) error {
	if !g.Enabled() {
		return nil
	}
	err := g.refusal(ip)
	if err == ErrExitGuard {
		return g.block()
	}
	return err
}

// refusal is checkDirect without telling anyone: a connection that is closed
// because an exit node was selected does not mean the exit node is missing.
func (g *ExitGuard) refusal(ip netip.Addr) error {
	if !g.Enabled() {
		return nil
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() {
		return nil // this device
	}
	if tsaddr.IsTailscaleIP(ip) {
		if g.allowCGNAT() && ip.Is4() {
			return nil
		}
		return ErrExitGuardTailnet
	}
	if !g.Enforcing() {
		return nil
	}
	if g.allowLAN.Load() && (ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		return nil
	}
	return ErrExitGuard
}

// A check at dial time is not enough: a connection stays on the path it was
// opened on. One opened directly while no exit node was selected — kept for
// reuse by the HTTP proxy, or carrying a CONNECT tunnel or a SOCKS5 session —
// would go on showing the device's own address after one was. So direct
// connections are kept track of, and those that may no longer be made are
// closed as soon as the prefs say so.

// directConn is a direct connection opened for the user.
type directConn struct {
	net.Conn
	g  *ExitGuard
	ip netip.Addr

	withoutAllow bool // see WithoutAllow
	unbound      bool // see trackUnbound
}

// directPacketConn is a directConn over UDP. It stays a net.PacketConn: the Go
// resolver tells datagrams from a stream by that.
type directPacketConn struct {
	*directConn
	net.PacketConn
}

func (c directPacketConn) Close() error                      { return c.directConn.Close() }
func (c directPacketConn) LocalAddr() net.Addr               { return c.directConn.LocalAddr() }
func (c directPacketConn) SetDeadline(t time.Time) error     { return c.directConn.SetDeadline(t) }
func (c directPacketConn) SetReadDeadline(t time.Time) error { return c.directConn.SetReadDeadline(t) }
func (c directPacketConn) SetWriteDeadline(t time.Time) error {
	return c.directConn.SetWriteDeadline(t)
}

func (c *directConn) Close() error {
	c.g.mu.Lock()
	delete(c.g.direct, c)
	c.g.mu.Unlock()
	return c.Conn.Close()
}

// CloseRead implements [nettype.HalfCloser], as sysConn does.
func (c *directConn) CloseRead() error {
	if hc, ok := c.Conn.(nettype.HalfCloser); ok {
		return hc.CloseRead()
	}
	return nil
}

// CloseWrite implements [nettype.HalfCloser], as sysConn does.
func (c *directConn) CloseWrite() error {
	if hc, ok := c.Conn.(nettype.HalfCloser); ok {
		return hc.CloseWrite()
	}
	return nil
}

// abort closes c at once. A plain close would let the kernel go on sending
// what it has buffered, on the very path that is not allowed any more.
func (c *directConn) abort() {
	inner := c.Conn
	if sc, ok := inner.(sysConn); ok {
		// SystemDial's wrapper closes in the background, after its caller
		// has gone on. Close what it wraps here; it still has to forget it.
		defer sc.Close()
		inner = sc.Conn
	}
	if tc, ok := inner.(*net.TCPConn); ok {
		tc.SetLinger(0)
	}
	inner.Close()
}

// Track takes charge of c, a connection to ip opened outside Tailscale, and
// returns the connection to use instead: it is closed when the guard no
// longer allows it. If that is already so, because an exit node was selected
// while c was being opened, c is closed and the refusal returned. With the
// switch off, and for this device's own addresses, c is returned as it is.
//
// trackCtx is Track for a connection dialed with ctx; see exit_allow.go.
func (g *ExitGuard) trackCtx(ctx context.Context, c net.Conn, ip netip.Addr) (net.Conn, error) {
	if !g.Enabled() || ip.Unmap().IsLoopback() {
		return c, nil
	}
	dc := &directConn{Conn: c, g: g, ip: ip, withoutAllow: isWithoutAllow(ctx)}
	g.mu.Lock()
	if g.direct == nil {
		g.direct = make(map[*directConn]struct{})
	}
	g.direct[dc] = struct{}{}
	g.mu.Unlock()
	// Only now, with dc registered: SetPrefs changes the state before it looks
	// at the connections, so one of the two sees the other.
	if err := g.checkDirectCtx(ctx, ip); err != nil {
		g.mu.Lock()
		delete(g.direct, dc)
		g.mu.Unlock()
		dc.abort()
		return nil, err
	}
	if pc, ok := c.(net.PacketConn); ok {
		return directPacketConn{dc, pc}, nil
	}
	return dc, nil
}

// closeRefused closes the direct connections that may no longer be made.
func (g *ExitGuard) closeRefused() {
	var refused []*directConn
	g.mu.Lock()
	for dc := range g.direct {
		if dc.refused() {
			refused = append(refused, dc)
			delete(g.direct, dc)
		}
	}
	g.mu.Unlock()
	for _, dc := range refused {
		dc.abort()
	}
	if len(refused) > 0 && g.OnClose != nil {
		g.OnClose(len(refused))
	}
}

// isRouted reports whether ip is reached through Tailscale.
func (g *ExitGuard) isRouted(ip netip.Addr) bool {
	if !g.Enabled() {
		return false
	}
	f := g.routed.Load()
	return f != nil && (*f)(ip.Unmap())
}

// checkResolve reports whether a name may be looked up outside MagicDNS. The
// lookup is refused along with the dial it is for: the resolver would
// otherwise learn the name of every connection the guard stops.
func (g *ExitGuard) checkResolve(host string) error {
	if !g.Enforcing() || g.ExitRouteUp() || len(g.allowedResolvers(host)) > 0 {
		return nil
	}
	return g.block()
}

func (g *ExitGuard) block() error {
	if g.OnBlock != nil {
		g.OnBlock()
	}
	return ErrExitGuard
}

// guardedResolver returns a dial function for a net.Resolver that asks the
// guard's resolvers through the exit node, or nil when names resolve as
// upstream resolves them.
func (d *Dialer) guardedResolver(host string) func(ctx context.Context, network, address string) (net.Conn, error) {
	g := d.ExitGuard
	if !g.Enforcing() {
		return nil
	}
	return d.allowResolverDial(host)
}

// resolverDial returns a dial function for a net.Resolver that goes round
// servers: the Go resolver asks again after a failure.
func resolverDial(servers []netip.AddrPort, none func() error, dial func(context.Context, string, netip.AddrPort) (net.Conn, error)) func(ctx context.Context, network, address string) (net.Conn, error) {
	var next atomic.Uint32
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		if len(servers) == 0 {
			return nil, none()
		}
		return dial(ctx, network, servers[int(next.Add(1)-1)%len(servers)])
	}
}

// exitLookupTimeout bounds each way through the exit node while a direct
// question may follow, so that it still fits into the caller's patience.
const exitLookupTimeout = 3 * time.Second

// lookupWithFallback looks host up with r. When a direct question is allowed
// and r has no answer — NXDOMAIN is one — it asks the guard's resolvers
// through the exit node, unless r did just that (triedPublic), and only then
// on the device's own network. Otherwise it is exactly r.LookupIP.
func (d *Dialer) lookupWithFallback(ctx context.Context, r *net.Resolver, network, host string, triedPublic bool) ([]net.IP, error) {
	g := d.ExitGuard
	// The guard's resolvers may be asked directly, and only host itself was
	// checked. With a dot at the end Go adds no search domain of the system,
	// which may be the tailnet's. Other resolvers and names still get them.
	// Without a guard host is never changed.
	exact, first := host, host
	if g.Enabled() && !g.SearchDomains {
		exact = strings.TrimSuffix(host, ".") + "."
	}
	if triedPublic && g.IsPublicName(host) {
		first = exact
	}
	if !g.MayAskDirectly(host) {
		return r.LookupIP(ctx, network, first)
	}
	answered := func(err error) bool {
		if err == nil {
			return true
		}
		var dnsErr *net.DNSError
		return errors.As(err, &dnsErr) && dnsErr.IsNotFound
	}
	bounded := func(r *net.Resolver, name string) ([]net.IP, error) {
		ctx, cancel := context.WithTimeout(ctx, exitLookupTimeout)
		defer cancel()
		return r.LookupIP(ctx, network, name)
	}
	ips, err := bounded(r, first)
	if !answered(err) && !triedPublic {
		if dial := d.guardedResolver(host); dial != nil {
			ips, err = bounded(&net.Resolver{PreferGo: true, Dial: dial}, exact)
		}
	}
	// Asked again: the option to ask directly is about the state now.
	if answered(err) || ctx.Err() != nil || !g.MayAskDirectly(host) {
		return ips, err
	}
	servers := g.DirectResolvers()
	if len(servers) == 0 {
		return ips, err
	}
	g.AskingDirectly()
	direct := &net.Resolver{PreferGo: true, Dial: resolverDial(servers, g.block,
		func(ctx context.Context, network string, ipp netip.AddrPort) (net.Conn, error) {
			c, err := d.SystemDial(ctx, network, ipp.String())
			return keepPacketConn(c), err
		})}
	return direct.LookupIP(ctx, network, exact)
}

// sysPacketConn is a sysConn over UDP. Like [directPacketConn] it stays a
// net.PacketConn for the Go resolver.
type sysPacketConn struct {
	sysConn
	net.PacketConn
}

func (c sysPacketConn) Close() error                       { return c.sysConn.Close() }
func (c sysPacketConn) LocalAddr() net.Addr                { return c.sysConn.LocalAddr() }
func (c sysPacketConn) SetDeadline(t time.Time) error      { return c.sysConn.SetDeadline(t) }
func (c sysPacketConn) SetReadDeadline(t time.Time) error  { return c.sysConn.SetReadDeadline(t) }
func (c sysPacketConn) SetWriteDeadline(t time.Time) error { return c.sysConn.SetWriteDeadline(t) }

// keepPacketConn makes what SystemDial returns a net.PacketConn again, if the
// connection in it is one.
func keepPacketConn(c net.Conn) net.Conn {
	if sc, ok := c.(sysConn); ok {
		if pc, ok := sc.Conn.(net.PacketConn); ok {
			return sysPacketConn{sc, pc}
		}
	}
	return c
}
