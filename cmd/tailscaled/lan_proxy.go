// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy

package main

// TailSocks Desktop: the proxies at addresses of the local network.
//
// The proxies always listen on 127.0.0.1. With TS_LAN_PROXY they also listen,
// on the same ports, at the addresses that the user chose, and never at any
// other one or at all of them. Without a password tailscaled does not start
// with it. --socks5-server and --outbound-http-proxy-listen take only loopback
// addresses, so there is no other way to open a proxy.
//
// An address is open only while all of this is certain:
//
//   - It is on the interface that the user chose, and that is an interface of
//     a local network; see net/lanaddr. The socket is bound to the interface.
//   - The policy that closes TailSocks's ports to the tailnets can be read
//     (desktop_reach.go), and so can the list of this computer's nodes.
//
// This is looked at when the network changes, and for each connection. If
// something of it is not so any more, the address is closed, its connections
// end, and the reason is in the state (serveLANProxy) and in a health warning.
// It never opens another address or port instead. After sleep, open addresses
// stay open if the chosen interface, address, kind, policy, and other chosen
// addresses on that interface are still the same; otherwise they close with
// the reason (see lan_sleep.go). With "return", which the user chooses, closed
// addresses also open again by themselves.
//
// Who may connect is up to lanaddr.CheckClient. It refuses every client with
// an address of this computer. So nothing that any tailscaled here passes on
// gets in, without having to know that daemon or its policy. The daemons of
// the accounts refuse it as well, see guardHost.
//
// Where a client may connect to is up to checkTarget.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/health"
	"tailscale.com/ipn/localapi"
	"tailscale.com/net/lanaddr"
	"tailscale.com/net/netmon"
	"tailscale.com/net/proxymux"
	"tailscale.com/net/tsdial"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"
)

// lanRetry is how often a closed address is looked at again with "return". A
// port can also become free without a change of the network.
const lanRetry = 30 * time.Second

// lanConfig is TS_LAN_PROXY as JSON.
type lanConfig struct {
	Addresses []lanaddr.Address `json:"addresses"`
	// Return opens an address again when it is back.
	Return bool `json:"return,omitzero"`
	// ThisComputer lets clients reach this computer's own programs, but never
	// the ports of TailSocks.
	ThisComputer bool `json:"this_computer,omitzero"`
	// Nodes is a file with the node keys of all accounts here. Each line begins
	// with one; what follows it is the layer's.
	Nodes string `json:"nodes"`
	// Clocks is what the layer has read when the user chose the addresses, or
	// right before it asked what is open. An older layer sends none.
	Clocks lanaddr.Clocks `json:"clocks,omitempty"`
}

// parseLANConfig returns nil if s is empty.
func parseLANConfig(s, password string) (*lanConfig, error) {
	if s == "" {
		return nil, nil
	}
	if lanProxyOff {
		return nil, errors.New("TS_LAN_PROXY is for the desktop; on Android the app opens the proxies itself")
	}
	if password == "" {
		return nil, errors.New("the proxies are opened to the local network only with a password (TS_SOCKS5_PASS)")
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields() // it could be one that closes something
	cfg := new(lanConfig)
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("TS_LAN_PROXY: %w", err)
	}
	if len(cfg.Addresses) == 0 || cfg.Nodes == "" {
		return nil, errors.New("TS_LAN_PROXY names no address or no nodes")
	}
	for i, a := range cfg.Addresses {
		if err := lanaddr.CheckAddr(a.Addr); err != nil {
			return nil, fmt.Errorf("TS_LAN_PROXY: %v: %w", a.Addr, err)
		}
		if a.Interface == "" || slices.ContainsFunc(cfg.Addresses[:i], func(b lanaddr.Address) bool { return a.Addr == b.Addr }) {
			return nil, fmt.Errorf("TS_LAN_PROXY: %v has no interface or is there twice", a.Addr)
		}
	}
	return cfg, nil
}

var errProxyNotLoopback = errors.New("it takes only a loopback address such as 127.0.0.1. " +
	"Only TS_LAN_PROXY opens the proxies at addresses of the local network, and only with a password")

// listenLoopback is net.Listen for TCP, but only on loopback.
func listenLoopback(addr string) (net.Listener, error) {
	if lanProxyOff {
		return net.Listen("tcp", addr) // see lan_proxy_off.go
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if host != "localhost" {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Unmap().IsLoopback() {
			return nil, fmt.Errorf("%q: %w", addr, errProxyNotLoopback)
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err == nil && !listenerOnLoopback(ln.Addr()) { // what localhost means here
		ln.Close()
		return nil, fmt.Errorf("%q is %v: %w", addr, ln.Addr(), errProxyNotLoopback)
	}
	return ln, err
}

type proxyLANKey struct{} // of true, for a client that is not this computer

func proxyFromLAN(ctx context.Context) bool {
	lan, _ := ctx.Value(proxyLANKey{}).(bool)
	return lan
}

// connFromLAN reports whether conn is of a client that is not this computer.
// It is, unless both its addresses are certainly loopback ones.
func connFromLAN(conn net.Conn) bool {
	if lanProxyOff {
		return false // see lan_proxy_off.go
	}
	return !addrIsLoopback(conn.LocalAddr()) || !addrIsLoopback(conn.RemoteAddr())
}

// Why an address is closed. The layer knows these.
const (
	lanClosedStarting  = "starting"  // not looked at yet
	lanClosedAddress   = "address"   // it is not there, or somewhere else
	lanClosedInterface = "interface" // it is not certain that this is a local network
	lanClosedNetwork   = "network"   // another address of the interface is gone
	lanClosedSleep     = "sleep"
	lanClosedPolicy    = "policy" // the policy cannot be read
	lanClosedPort      = "port"   // the port cannot be opened there
	lanClosedUnknown   = "unknown"
)

type lanProblem struct {
	code string
	err  error
}

// lanProxy is open in the daemon with TS_LAN_PROXY, and otherwise nil.
var ownLANProxy atomic.Pointer[lanProxy]

type lanProxy struct {
	logf   logger.Logf
	refuse logger.Logf // for what any device there can cause
	cfg    *lanConfig

	socks, http uint16                             // 0 is none
	serve       func(socksLn, httpLn net.Listener) // either can be nil; must not wait

	// These are replaced in tests.
	read    func() ([]lanaddr.Interface, error)
	kindOf  func(lanaddr.Interface) (lanaddr.Kind, error)
	listen  func(ctx context.Context, i lanaddr.Interface, ip netip.Addr, port uint16) (net.Listener, error)
	udp     func(ctx context.Context, i lanaddr.Interface, ip netip.Addr, kindOf func(lanaddr.Interface) (lanaddr.Kind, error)) (net.PacketConn, error)
	sleep   *lanSleep
	known   func() error // why the policy is not known, or nil
	changed func()       // after each change of the state, without mu

	mu    sync.Mutex
	at    []*lanAt
	retry *time.Timer
}

// lanAt is one of the addresses that the user chose.
type lanAt struct {
	lanaddr.Address
	open *lanOpen // nil while it is closed, for the reason why
	why  lanProblem
}

// lanOpen is an address while it is open.
type lanOpen struct {
	at    *lanAt
	iface lanaddr.Interface
	lns   []net.Listener
	conns map[*lanConn]struct{}
}

func newLANProxy(logf logger.Logf, cfg *lanConfig, socks, http uint16, serve func(socksLn, httpLn net.Listener)) *lanProxy {
	p := &lanProxy{
		logf: logf, refuse: logger.RateLimitedFn(logf, time.Minute, 3, 20),
		cfg: cfg, socks: socks, http: http, serve: serve,
		read: lanaddr.Read, kindOf: lanaddr.KindOf, listen: lanaddr.Listen,
		udp: lanaddr.ListenUDP, sleep: newLANSleep(cfg),
		known: lanPolicyKnown, changed: lanHealth,
	}
	for _, a := range cfg.Addresses {
		p.at = append(p.at, &lanAt{Address: a, why: lanProblem{lanClosedStarting, errors.New("it was not opened yet")}})
	}
	return p
}

// start opens the addresses. Without a monitor nobody would say that the
// network has changed, so nothing is opened.
func (p *lanProxy) start(m *netmon.Monitor) {
	if m == nil {
		p.closeAll(lanProblem{lanClosedUnknown, errors.New("changes of the network cannot be noticed")})
		return
	}
	m.RegisterChangeCallback(func(d *netmon.ChangeDelta) { p.networkChanged(d.TimeJumped()) })
	p.look(true)
}

func (p *lanProxy) networkChanged(slept bool) {
	p.look(p.cfg.Return)
}

// look closes what must not be open, and opens the rest if mayOpen is set.
func (p *lanProxy) look(mayOpen bool) {
	ifaces, readErr := p.read()
	slept := p.sleep.problem() // after what is read
	p.checkWith(ifaces, readErr, slept, mayOpen)
}

func (p *lanProxy) checkWith(ifaces []lanaddr.Interface, readErr error, slept lanProblem, mayOpen bool) {
	p.mu.Lock()
	changed := false
	lost := map[string]bool{} // interfaces that lost one of their addresses
	for _, at := range p.at {
		iface, why := p.problem(at, ifaces, readErr, true)
		// Keep an open address open over sleep only when checks confirm the
		// same chosen interface and address; otherwise close with the reason.
		if why.code == "" && slept.code != "" && (at.open == nil || slept.code != lanClosedSleep) {
			why = slept
		}
		switch {
		case why.code != "":
			if at.open != nil && why.code == lanClosedAddress {
				lost[at.Interface] = true
			}
			changed = p.closeLocked(at, why) || changed
		// A late startup check must not reopen an address closed by a
		// concurrent network change unless the user enabled automatic return.
		case at.open == nil && mayOpen && (at.why.code == lanClosedStarting || p.cfg.Return):
			p.openLocked(at, iface)
			changed = true
		}
	}
	if !p.cfg.Return {
		for _, at := range p.at {
			if at.open != nil && lost[at.Interface] {
				why := fmt.Errorf("another address of %s is gone, so it can be in another network now", at.Interface)
				changed = p.closeLocked(at, lanProblem{lanClosedNetwork, why}) || changed
			}
		}
	}
	p.retryLocked()
	p.mu.Unlock()
	if changed {
		p.changed()
	}
}

// retryLocked looks again later, if an address may then open by itself.
func (p *lanProxy) retryLocked() {
	if p.retry != nil {
		p.retry.Stop()
		p.retry = nil
	}
	if p.cfg.Return && slices.ContainsFunc(p.at, func(at *lanAt) bool { return at.open == nil }) {
		p.retry = time.AfterFunc(lanRetry, func() { p.look(true) })
	}
}

// problem returns why at must not be open now, or the interface it is on. An
// interface does not change what it is while it has the same index, so kind
// can be left out for a connection.
func (p *lanProxy) problem(at *lanAt, ifaces []lanaddr.Interface, readErr error, kind bool) (lanaddr.Interface, lanProblem) {
	if readErr != nil {
		return lanaddr.Interface{}, lanProblem{lanClosedUnknown, fmt.Errorf("this computer's addresses cannot be read: %w", readErr)}
	}
	iface, err := lanaddr.Find(ifaces, at.Address)
	if err != nil {
		return iface, lanProblem{lanClosedAddress, err}
	}
	if at.open != nil && at.open.iface.Index != iface.Index {
		return iface, lanProblem{lanClosedAddress, fmt.Errorf("%s is another interface now, with the same name", at.Interface)}
	}
	if kind {
		if _, err := p.kindOf(iface); err != nil {
			return iface, lanProblem{lanClosedInterface, err}
		}
	}
	if err := p.known(); err != nil {
		return iface, lanProblem{lanClosedPolicy, fmt.Errorf("it is not known what must stay closed to the tailnet: %w", err)}
	}
	return iface, lanProblem{}
}

func (p *lanProxy) openLocked(at *lanAt, iface lanaddr.Interface) {
	o := &lanOpen{at: at, iface: iface, conns: map[*lanConn]struct{}{}}
	ports := []uint16{p.socks, p.http}
	if p.socks == p.http {
		ports = ports[:1]
	}
	var lns []net.Listener // like ports, nil for 0
	for _, port := range ports {
		if port == 0 {
			lns = append(lns, nil)
			continue
		}
		ln, err := p.listen(context.Background(), iface, at.Addr, port)
		if err != nil {
			for _, ln := range o.lns {
				ln.Close()
			}
			at.why = lanProblem{lanClosedPort, fmt.Errorf("port %d cannot be opened there: %w", port, err)}
			p.logf("%v stays closed: %v", at.Address, at.why.err)
			return
		}
		o.lns = append(o.lns, ln)
		lns = append(lns, &lanListener{ln, p, o})
	}
	at.open, at.why = o, lanProblem{}
	p.logf("the proxies are open to the local network at %v, with the password, ports %v", at.Address, ports)
	if len(lns) == 1 {
		if lns[0] != nil {
			p.serve(proxymux.SplitSOCKSAndHTTP(lns[0]))
		}
		return
	}
	p.serve(lns[0], lns[1])
}

// closeLocked reports whether that changed something.
func (p *lanProxy) closeLocked(at *lanAt, why lanProblem) bool {
	o := at.open
	if o == nil {
		// The first reason stays, unless it could open by itself.
		if !p.cfg.Return && at.why.code != lanClosedStarting || at.why.code == why.code {
			return false
		}
		at.why = why
		return true
	}
	at.open, at.why = nil, why
	for _, ln := range o.lns {
		ln.Close()
	}
	for c := range o.conns {
		c.Conn.Close()
	}
	p.logf("closed the proxies to the local network at %v, and %d connection(s): %v", at.Address, len(o.conns), why.err)
	o.conns = nil
	return true
}

func (p *lanProxy) closeAll(why lanProblem) {
	p.mu.Lock()
	changed := false
	for _, at := range p.at {
		changed = p.closeLocked(at, why) || changed
	}
	p.mu.Unlock()
	if changed {
		p.changed()
	}
}

// admit returns conn, which came to o, if it may connect.
func (p *lanProxy) admit(o *lanOpen, conn net.Conn) (net.Conn, error) {
	local, err1 := netip.ParseAddrPort(conn.LocalAddr().String())
	remote, err2 := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	if local.Addr().Unmap() != o.at.Addr {
		return nil, fmt.Errorf("it came to %v", local.Addr())
	}
	ifaces, readErr := p.read()
	p.checkSleepWith(ifaces, readErr) // after what is read
	p.mu.Lock()
	if o.at.open != o {
		err := error(net.ErrClosed)
		if o.at.why.err != nil {
			err = o.at.why.err
		}
		p.mu.Unlock()
		return nil, err
	}
	_, why := p.problem(o.at, ifaces, readErr, false)
	p.mu.Unlock()
	if why.code != "" {
		p.look(false) // the same for the other addresses
		return nil, why.err
	}
	if err := lanaddr.CheckClient(ifaces, o.iface, remote.Addr(), p.kindOf); err != nil {
		return nil, err
	}
	c := &lanConn{conn, p, o}
	p.mu.Lock()
	defer p.mu.Unlock()
	if o.at.open != o {
		return nil, net.ErrClosed
	}
	o.conns[c] = struct{}{}
	return c, nil
}

// lanListener accepts only what admit returns. Nothing is read from or sent to
// the others.
type lanListener struct {
	net.Listener
	p *lanProxy
	o *lanOpen
}

func (ln *lanListener) Accept() (net.Conn, error) {
	for {
		conn, err := ln.Listener.Accept()
		if err != nil {
			return nil, err
		}
		c, err := ln.p.admit(ln.o, conn)
		if err == nil {
			return c, nil
		}
		ln.p.refuse("refused a connection from %v to %v: %v", conn.RemoteAddr(), conn.LocalAddr(), err)
		if tcp, ok := conn.(*net.TCPConn); ok {
			tcp.SetLinger(0) // a reset says no
		}
		conn.Close()
	}
}

type lanConn struct {
	net.Conn
	p *lanProxy
	o *lanOpen
}

func (c *lanConn) Close() error {
	c.p.mu.Lock()
	delete(c.o.conns, c)
	c.p.mu.Unlock()
	return c.Conn.Close()
}

// CloseRead forwards an explicit read shutdown when supported.
func (c *lanConn) CloseRead() error {
	if hc, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return hc.CloseRead()
	}
	return nil
}

func (c *lanConn) CloseWrite() error {
	if hc, ok := c.Conn.(nettype.TCPWriteCloser); ok {
		return hc.CloseWrite()
	}
	return nil
}

// proxyUDPListen is the SOCKS5 server's UDPListen.
func proxyUDPListen(client net.Conn) (net.PacketConn, error) {
	if !connFromLAN(client) {
		host, _, err := net.SplitHostPort(client.LocalAddr().String())
		if err != nil {
			return nil, err
		}
		return net.ListenPacket("udp", net.JoinHostPort(host, "0"))
	}
	p := ownLANProxy.Load()
	if p == nil {
		return nil, net.ErrClosed
	}
	return p.listenUDP(client)
}

// listenUDP opens a port for a client of one of the addresses. It ends with
// the client's connection, so also when the address is closed.
func (p *lanProxy) listenUDP(client net.Conn) (net.PacketConn, error) {
	local, err := netip.ParseAddrPort(client.LocalAddr().String())
	if err != nil {
		return nil, err
	}
	p.checkSleep()
	p.mu.Lock()
	defer p.mu.Unlock()
	var whyErr error
	for _, at := range p.at {
		if at.Addr == local.Addr().Unmap() {
			if at.open != nil {
				return p.udp(context.Background(), at.open.iface, at.Addr, p.kindOf)
			}
			whyErr = at.why.err
		}
	}
	if p.sleep.active() && whyErr != nil {
		return nil, fmt.Errorf("%w: %w", whyErr, net.ErrClosed)
	}
	return nil, net.ErrClosed
}

// What checkTarget refuses.
var (
	errLANHere  = errors.New("devices of the local network cannot reach this computer itself through its proxy")
	errLANPorts = errors.New("devices of the local network cannot reach TailSocks's own ports through a proxy")
	errLANNode  = errors.New("this is another account of TailSocks on this computer. Devices of the local network cannot reach it through a proxy")
)

// lanDial returns dial for clients of the local network.
func lanDial(dial proxyDialFunc) proxyDialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		p := ownLANProxy.Load()
		if p == nil {
			return nil, net.ErrClosed
		}
		return dial(tsdial.WithDialCheck(ctx, p.checkTarget), network, addr)
	}
}

// checkTarget returns why a client of the local network may not connect there.
// ipp is what a name was resolved to. Besides loopback and the addresses of
// this computer's interfaces, these lead to its programs:
//
//   - this node's own addresses in the tailnet, and those of its services.
//     netstack passes them on to localhost;
//   - 100.100.100.100, where Taildrive and MagicDNS are;
//   - the node of another account here, if that is in the same tailnet, and
//     whatever it is a router for. Its exit node leads out again;
//   - multicast and broadcast.
//
// With ThisComputer only loopback and the interfaces are open, and no port of
// TailSocks: it could lead into another account's tailnet.
func (p *lanProxy) checkTarget(network string, ipp netip.AddrPort) error {
	ip := ipp.Addr().Unmap().WithZone("")
	route := proxyRoute.Load()
	if route == nil {
		return errors.New("it is not known which addresses lead to this computer")
	}
	node, bits, self, ok := (*route)(ip)
	if self {
		return errLANHere
	}
	if ok && bits > 0 {
		nodes, err := readLANNodes(p.cfg.Nodes)
		if err != nil {
			return err
		}
		if slices.Contains(nodes, node) {
			return errLANNode
		}
	}
	ifaces, err := p.read()
	if err != nil {
		return fmt.Errorf("this computer's addresses cannot be read: %w", err)
	}
	if !lanaddr.Owns(ifaces, ip) {
		return nil
	}
	if !p.cfg.ThisComputer || !ip.IsLoopback() && !lanaddr.Has(ifaces, ip) {
		return errLANHere
	}
	proto, own := ipproto.TCP, ipp.Port() == p.socks || ipp.Port() == p.http
	if strings.HasPrefix(network, "udp") {
		proto, own = ipproto.UDP, false
	}
	closed := proxyClosed.Load()
	if own || closed == nil || p.known() != nil || (*closed)()(proto, ipp.Port()) {
		return errLANPorts
	}
	return nil
}

// readLANNodes reads lanConfig.Nodes. A line that cannot be read is an error:
// it may be the node that is asked about.
func readLANNodes(file string) (nodes []key.NodePublic, err error) {
	b, err := os.ReadFile(file)
	// On Windows the file may be unreadable while the layer replaces it.
	for try := 0; err != nil && try < 3; try++ {
		time.Sleep(10 * time.Millisecond)
		b, err = os.ReadFile(file)
	}
	if err != nil {
		return nil, fmt.Errorf("the nodes of this computer are not known: %w", err)
	}
	for line := range bytes.Lines(b) {
		fields := bytes.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var k key.NodePublic
		if err := k.UnmarshalText(fields[0]); err != nil {
			return nil, fmt.Errorf("the nodes of this computer are not known: %s: %w", file, err)
		}
		nodes = append(nodes, k)
	}
	return nodes, nil
}

// lanPolicyKnown is lanProxy.known.
func lanPolicyKnown() error {
	known := proxyPolicyKnown.Load()
	if known == nil {
		return errors.New("this tailscaled has no such policy")
	}
	if err := (*known)(); err != nil {
		return err
	}
	if p := ownLANProxy.Load(); p != nil {
		_, err := readLANNodes(p.cfg.Nodes)
		return err
	}
	return nil
}

// lanState is what serveLANProxy answers.
type lanState struct {
	Addresses []lanStateAt `json:"addresses"`
	// SleepChecked is checksSleep. The layer relies on it, see openLAN there.
	SleepChecked bool `json:"sleep_checked,omitzero"`
}

type lanStateAt struct {
	lanaddr.Address
	Open   bool   `json:"open"`
	Closed string `json:"closed,omitempty"` // a code such as lanClosedAddress
	Reason string `json:"reason,omitempty"`
}

func (p *lanProxy) state() lanState {
	s := lanState{Addresses: []lanStateAt{}}
	if p == nil {
		return s
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, at := range p.at {
		a := lanStateAt{Address: at.Address, Open: at.open != nil, Closed: at.why.code}
		if at.why.err != nil {
			a.Reason = at.why.err.Error()
		}
		s.Addresses = append(s.Addresses, a)
	}
	return s
}

func init() {
	localapi.Register("tailsocks-lan-proxy", serveLANProxy)
}

func serveLANProxy(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	if !h.PermitRead {
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(ownLANProxy.Load().answer())
}

// answer is the state after a check for sleep.
func (p *lanProxy) answer() lanState {
	if p == nil {
		return p.state()
	}
	p.checkSleep()
	s := p.state()
	s.SleepChecked = p.checksSleep()
	return s
}

var lanWarnable = health.Register(&health.Warnable{
	Code:     "tailsocks-lan-proxy",
	Title:    "Proxies closed to the local network",
	Severity: health.SeverityMedium,
	Text: func(a health.Args) string {
		return "The proxies should be open to the local network, but they are closed there. " +
			"They still work on this computer. The reason: " + a[health.ArgError]
	},
})

// lanHealth is lanProxy.changed.
func lanHealth() {
	ht := proxyHealth.Load()
	if ht == nil {
		return
	}
	var why []string
	for _, a := range ownLANProxy.Load().state().Addresses {
		if !a.Open {
			why = append(why, fmt.Sprintf("%v: %s", a.Address, a.Reason))
		}
	}
	if len(why) == 0 {
		ht.SetHealthy(lanWarnable)
		return
	}
	ht.SetUnhealthy(lanWarnable, health.Args{health.ArgError: strings.Join(why, "; ")})
}
