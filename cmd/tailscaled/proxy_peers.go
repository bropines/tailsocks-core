// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy

package main

// TailSocks: which of the proxies' clients are peers, and for how long.
//
// netstack forwards a peer's connection to a proxy from a loopback address,
// and asks the policy only when the connection starts. Closing the proxy to
// the tailnet left the open ones alone, while guardProxyDial then took the
// proxy for this device's own: over a kept HTTP connection, a SOCKS5 one
// without a request yet or a UDP association, a peer could reach this device's
// localhost, and go on using the proxy.
//
// So each connection is asked who is behind it, once it has sent something
// and before it is answered. The answer holds for as long as it is open: a
// peer that closes its side makes netstack forget it, also while the proxy has
// a request of it to read. A peer is never let through to loopback, and its
// connections end about a second after the proxy is closed to the tailnet.
// Nothing runs for that while no peer uses the proxy.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"tailscale.com/net/tsdial"
	"tailscale.com/types/logger"
)

var errProxyClosed = errors.New("this proxy is closed to the tailnet")

// proxyPollPolicy is how often the policy is read while peers use a proxy.
const proxyPollPolicy = time.Second

type (
	proxyPeerKey   struct{} // of a netip.Addr, the peer
	proxyClientKey struct{} // of a *proxyClient
)

// proxyPeer returns the peer that the client with the context ctx is, or the
// zero Addr.
func proxyPeer(ctx context.Context) netip.Addr {
	peer, _ := ctx.Value(proxyPeerKey{}).(netip.Addr)
	return peer
}

// peerBehind returns the peer behind addr, from which something was read, or
// the zero Addr.
func peerBehind(proto string, addr net.Addr) netip.Addr {
	behind := proxyPeerBehind.Load()
	if behind == nil || addr == nil {
		return netip.Addr{}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.Addr{}
	}
	peer, ok := (*behind)(proto, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	if !ok {
		return netip.Addr{}
	}
	return peer
}

// proxyClient is a client's connection, and the peer behind it.
type proxyClient struct {
	conn net.Conn
	peer func() netip.Addr // must not be called before something was read
}

func newProxyClient(conn net.Conn) *proxyClient {
	return &proxyClient{conn, sync.OnceValue(func() netip.Addr { return peerBehind("tcp", conn.RemoteAddr()) })}
}

// proxyPeers is what peers are doing at the proxy on port.
type proxyPeers struct {
	logf logger.Logf
	port uint16
	poll time.Duration // proxyPollPolicy, except in tests

	mu       sync.Mutex
	active   map[*proxyClient]int // with how many requests; HTTP has one at a time
	watching bool
}

func newProxyPeers(logf logger.Logf, ln net.Listener) *proxyPeers {
	return &proxyPeers{logf: logf, port: listenerPort(ln.Addr()), poll: proxyPollPolicy, active: map[*proxyClient]int{}}
}

// enter returns the context for what c asks for, or an error if it is a peer
// and the proxy is closed to the tailnet. Until release is called, c is closed
// when that happens.
func (p *proxyPeers) enter(ctx context.Context, c *proxyClient) (_ context.Context, release func(), _ error) {
	if connFromLAN(c.conn) { // TailSocks desktop: lan_proxy.go has let it in
		return context.WithValue(ctx, proxyLANKey{}, true), func() {}, nil
	}
	peer := c.peer()
	if !peer.IsValid() {
		return ctx, func() {}, nil
	}
	if !tailnetReaches(p.port) {
		return nil, nil, errProxyClosed
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active[c]++
	if !p.watching {
		p.watching = true
		go p.watch()
	}
	return context.WithValue(ctx, proxyPeerKey{}, peer), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.active[c]--; p.active[c] <= 0 {
			delete(p.active, c)
		}
	}, nil
}

// watch closes the peers' connections once the proxy is closed to the tailnet,
// and ends when there are none.
func (p *proxyPeers) watch() {
	t := time.NewTicker(p.poll)
	defer t.Stop()
	for range t.C {
		reaches := tailnetReaches(p.port)
		var end []net.Conn
		p.mu.Lock()
		if !reaches {
			for c := range p.active {
				end = append(end, c.conn)
			}
			clear(p.active)
		}
		done := len(p.active) == 0
		if done {
			p.watching = false
		}
		p.mu.Unlock()
		for _, c := range end {
			c.Close()
		}
		if len(end) > 0 {
			p.logf("the proxy on port %d was closed to the tailnet: ended %d connection(s) from there", p.port, len(end))
		}
		if done {
			return
		}
	}
}

// admit is the SOCKS5 server's Admit.
func (p *proxyPeers) admit(ctx context.Context, client net.Conn) (context.Context, func(), error) {
	return p.enter(ctx, newProxyClient(client))
}

// httpConnContext is the HTTP server's ConnContext.
func httpConnContext(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, proxyClientKey{}, newProxyClient(conn))
}

// handler returns h for the clients that enter lets through.
func (p *proxyPeers) handler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := r.Context().Value(proxyClientKey{}).(*proxyClient)
		if !ok {
			http.Error(w, "the client's connection is not known", http.StatusInternalServerError)
			return
		}
		ctx, release, err := p.enter(r.Context(), c)
		if err != nil {
			w.Header().Set("Connection", "close")
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		defer release()
		if proxyFromLAN(ctx) {
			// TailSocks desktop: the sites do not learn the client's
			// address in its own network. Nil stops ReverseProxy.
			r.Header["X-Forwarded-For"] = nil
		}
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

// proxyTransports keeps the connections that were made without the guard away
// from the clients it stands for: a kept one is used again without a dial, so
// nothing would be asked. One to localhost, made for a local app, could be
// used for a peer.
type proxyTransports struct {
	guards         func(ctx context.Context) bool
	plain, guarded http.RoundTripper
	lan            http.RoundTripper // TailSocks desktop: only for the clients of lan_proxy.go
}

func newProxyTransports(ln net.Listener, dialer *tsdial.Dialer, dial proxyDialFunc) http.RoundTripper {
	return &proxyTransports{proxyGuards(ln), dialer.ProxyTransport(dial), dialer.ProxyTransport(refuseLoopback(dial)),
		dialer.ProxyTransport(lanDial(dial))}
}

func (t *proxyTransports) RoundTrip(r *http.Request) (*http.Response, error) {
	if proxyFromLAN(r.Context()) {
		return t.lan.RoundTrip(r)
	}
	if t.guards(r.Context()) {
		return t.guarded.RoundTrip(r)
	}
	return t.plain.RoundTrip(r)
}

// proxyUDPContext is the SOCKS5 server's UDPContext. A datagram is also a
// peer's if its sender is one while its client is not, which is so only while
// the person has switched off the check of proxyUDPSender.
func proxyUDPContext(ctx context.Context, sender netip.AddrPort) context.Context {
	if proxyPeer(ctx).IsValid() {
		return ctx
	}
	if peer := peerBehind("udp", net.UDPAddrFromAddrPort(sender)); peer.IsValid() {
		return context.WithValue(ctx, proxyPeerKey{}, peer)
	}
	return ctx
}

// proxyUDPBindAddr is the SOCKS5 server's UDPBindAddr: peers reach its UDP
// ports at this node's Tailscale address. They were told 127.0.0.1, where
// their connection was forwarded to, and sent their datagrams to themselves.
func proxyUDPBindAddr(ctx context.Context) netip.Addr {
	peer, own := proxyPeer(ctx), proxyOwnAddr.Load()
	if !peer.IsValid() || own == nil {
		return netip.Addr{}
	}
	return (*own)(peer)
}
