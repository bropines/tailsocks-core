// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

// TailSocks: the HTTP proxy keeps connections for reuse, and one made through
// an exit node goes nowhere once that node carries the traffic no more: nothing
// closes it, and the next request waits on it until the client gives up. So
// the kept connections are dropped when the exit node changes.

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"tailscale.com/types/key"
)

// ExitPath is the peers carrying the IPv4 and IPv6 default routes, zero where
// there is none.
type ExitPath [2]key.NodePublic

// SetExitPathFunc sets how the current [ExitPath] is looked up. It must be
// what dials consult — the routes, not the prefs, which change first: in
// between, a connection could still be made the old way and kept as a new one.
func (d *Dialer) SetExitPathFunc(f func() ExitPath) { d.exitPath.Store(&f) }

// ProxyTransport returns a transport that dials with dial and reuses
// connections only while the exit node stays the same. Requests that are
// under way when it changes are left alone.
func (d *Dialer) ProxyTransport(dial func(ctx context.Context, network, addr string) (net.Conn, error)) http.RoundTripper {
	return &exitPathTransport{d: d, dial: dial}
}

type exitPathTransport struct {
	d    *Dialer
	dial func(ctx context.Context, network, addr string) (net.Conn, error)

	mu   sync.Mutex
	path ExitPath        // of cur
	cur  *http.Transport // or nil before the first request
}

func (t *exitPathTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.transport().RoundTrip(r)
}

// transport returns the transport for the current exit node. A changed one
// gets a new transport rather than the old one emptied: a request still under
// way would put its connection back there for the next to take.
func (t *exitPathTransport) transport() *http.Transport {
	var path ExitPath
	if f := t.d.exitPath.Load(); f != nil {
		path = (*f)()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur != nil && path == t.path {
		return t.cur
	}
	if t.cur != nil {
		t.cur.CloseIdleConnections()
	}
	t.path = path
	t.cur = &http.Transport{
		DialContext: t.dial,
		// For a request that had the old transport in hand and got to use
		// it only after it was emptied: what it leaves there is not kept
		// for good.
		IdleConnTimeout: 90 * time.Second,
	}
	return t.cur
}
