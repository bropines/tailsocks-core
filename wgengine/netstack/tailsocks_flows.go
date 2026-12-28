// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

// TailSocks Desktop: flows to localhost whose port has been closed since they
// began.
//
// GuardLoopback asks the policy when a flow begins, and the flow then stays.
// The proxies know the peers of their own daemon (cmd/tailscaled's
// proxy_peers.go). A peer of another account comes through that account's
// daemon and looks like a local program to them, and only the daemon that
// forwards the flow knows better. So it asks again once the flow is connected
// and before any data passes. Whatever took the time in between, a listener
// that opened after its port was closed everywhere gets nothing. After that,
// about every second, it ends the flows to ports that are closed by name.
// Other flows stay, also where strict mode would refuse a new one.
//
// Nothing runs for this while no flow is forwarded to localhost.

import (
	"sync"
	"time"

	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
)

type forwardedFlows struct {
	logf   logger.Logf
	allow  func(proto ipproto.Proto, port uint16) bool
	closed func() func(proto ipproto.Proto, port uint16) bool
	poll   time.Duration // a second, except in tests

	mu       sync.Mutex
	flows    map[*forwardedFlow]bool
	watching bool
}

type forwardedFlow struct {
	proto ipproto.Proto
	port  uint16
	end   func()
}

// EndClosedFlows makes ns end flows that it forwards to localhost: at once if
// allow refuses them after they are connected, and later if closed does. closed
// is called about every second while there are any, and what it returns is
// asked about each of them. It must be called before Start.
func (ns *Impl) EndClosedFlows(logf logger.Logf, allow func(proto ipproto.Proto, port uint16) bool, closed func() func(proto ipproto.Proto, port uint16) bool) {
	ns.flows = &forwardedFlows{logf: logf, allow: allow, closed: closed, poll: time.Second, flows: map[*forwardedFlow]bool{}}
}

// enter is called for a flow that is connected, before any data passes. end
// must close both sides and may be called more than once. It is not called
// any more after release.
func (f *forwardedFlows) enter(proto ipproto.Proto, port uint16, end func()) (release func()) {
	if f == nil {
		return func() {}
	}
	flow := &forwardedFlow{proto, port, end}
	f.mu.Lock()
	f.flows[flow] = true
	if !f.watching {
		f.watching = true
		go f.watch()
	}
	f.mu.Unlock()
	if !f.allow(proto, port) {
		f.logf("netstack: refused a flow from the tailnet: %v port %d was closed while it was connecting", proto, port)
		end()
	}
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		delete(f.flows, flow)
	}
}

// watch ends when there are no flows.
func (f *forwardedFlows) watch() {
	t := time.NewTicker(f.poll)
	defer t.Stop()
	for range t.C {
		closed := f.closed()
		ended := 0
		f.mu.Lock()
		for flow := range f.flows {
			if closed(flow.proto, flow.port) {
				// With the lock: after release the flow's port may be
				// somebody else's. It only closes sockets and
				// removes the flow's record.
				flow.end()
				delete(f.flows, flow)
				ended++
			}
		}
		done := len(f.flows) == 0
		if done {
			f.watching = false
		}
		f.mu.Unlock()
		if ended > 0 {
			f.logf("netstack: ended %d flow(s) from the tailnet: their ports are closed now", ended)
		}
		if done {
			return
		}
	}
}
