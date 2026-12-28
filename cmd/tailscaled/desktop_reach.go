// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

// TailSocks Desktop: where the policy of android_loopback.go comes from on a
// computer, and what happens without it.
//
// Several accounts run at once, each in its own daemon, and a peer of one
// reaches the listeners of all of them on 127.0.0.1. Only the layer knows
// their ports. It writes them into a file of its own for each daemon and
// names that file in TS_TAILNET_REACH_FILE. The path is never made from the
// socket's: on Windows that is a pipe, and any local user could make a pipe
// "beside" it.
//
// Without a usable file the ports of the other accounts are not known, so
// every local port is closed to the tailnet until the file can be read, and a
// health warning says why. A line that cannot be read counts too: it may be
// the one that closes a proxy.
//
// Remote management does not exist here, so its port is like any other, and
// forwardRemoteManagement does nothing. Its switch, too, would be looked for
// beside the socket, and on Windows any local user could make it.

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"tailscale.com/health"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
)

// reachPoll is how often the file is read again while it cannot be used.
// Otherwise it is only read when somebody asks.
const reachPoll = 2 * time.Second

var reachWarnable = health.Register(&health.Warnable{
	Code:     "tailsocks-tailnet-reach",
	Title:    "Local services closed to the tailnet",
	Severity: health.SeverityMedium,
	Text: func(a health.Args) string {
		return "TailSocks cannot read which of its ports must stay closed to the tailnet, so all ports " +
			"of this computer are closed to it, also those of other programs. Restart the account. " +
			"The reason: " + a[health.ArgError]
	},
})

// newDesktopReach returns the allow list for a daemon on a computer.
func newDesktopReach(logf logger.Logf, file string, relays *udpRelays, ht *health.Tracker) *loopbackAllow {
	a := &loopbackAllow{logf: logf, file: file, desktop: true, relays: relays}
	var warning atomic.Bool
	a.onFailsafe = func(why string) {
		if !warning.CompareAndSwap(false, true) {
			return
		}
		// Not here: a connection must not wait for the health tracker's lock.
		go func() {
			for ; why != ""; why = a.reread().failsafe {
				ht.SetUnhealthy(reachWarnable, health.Args{health.ArgError: why})
				time.Sleep(reachPoll)
			}
			ht.SetHealthy(reachWarnable)
			warning.Store(false)
		}()
	}
	a.reread() // so that the warning does not wait for the first connection
	return a
}

// reachForMode returns the allow list of this daemon. netstackOnly says that
// peers reach this computer's addresses only through netstack.
//
// With a TUN device the system itself takes those connections, and no list of
// netstack closes them. Nobody writes the file then. The other ways through
// netstack to localhost stay closed, but the warning would say that programs
// are closed to the tailnet though peers may reach them, so there is none.
func reachForMode(netstackOnly bool, logf logger.Logf, file string, relays *udpRelays, ht *health.Tracker) *loopbackAllow {
	if netstackOnly {
		return newDesktopReach(logf, file, relays, ht)
	}
	return &loopbackAllow{logf: logf, file: file, desktop: true, relays: relays}
}

// reread reads the policy, even if the last one is not too old yet (see
// current). Like there, there is one read at a time. The layer opens the
// proxies of a new account a little more than tailnetReachTTL after it has
// closed their ports in every policy, so it relies on how fresh counts.
func (a *loopbackAllow) reread() *reachPolicy {
	a.reading.Lock()
	defer a.reading.Unlock()
	return a.readLocked()
}

// closes is for netstack.Impl.EndClosedFlows: which ports are closed by name
// now. These are the proxies of all accounts, except in strict mode and while
// the policy cannot be used: then nothing is named, new flows are refused, and
// the others stay. The relays of udp_relays.go count as named in either mode.
func (a *loopbackAllow) closes() func(proto ipproto.Proto, port uint16) bool {
	p := a.current()
	relays, err := a.relays.closedPorts()
	return func(proto ipproto.Proto, port uint16) bool {
		return slices.Contains(p.closed, reachPort{proto, port}) ||
			proto == ipproto.UDP && err == nil && relays[port] // the next read of the policy shows the error
	}
}

// loadDesktop is load on a computer.
func (a *loopbackAllow) loadDesktop() *reachPolicy {
	closed := func(err error) *reachPolicy { return &reachPolicy{strict: true, failsafe: err.Error()} }
	if a.file == "" {
		return closed(errors.New("TS_TAILNET_REACH_FILE is not set"))
	}
	// Nobody uses port 0, so this does not ask the policy that is being read.
	if _, err := a.relays.allows(0); err != nil {
		return closed(err)
	}
	b, err := os.ReadFile(a.file)
	// On Windows the file may be unreadable while the layer replaces it.
	for try := 0; err != nil && try < 3; try++ {
		time.Sleep(10 * time.Millisecond)
		b, err = os.ReadFile(a.file)
	}
	if err != nil {
		return closed(err)
	}
	p, bad, err := parseTailnetReach(b)
	if err == nil && len(bad) > 0 {
		err = fmt.Errorf("these lines are not known: %q", bad)
	}
	if err != nil {
		return closed(fmt.Errorf("%s: %w", a.file, err))
	}
	return p
}
