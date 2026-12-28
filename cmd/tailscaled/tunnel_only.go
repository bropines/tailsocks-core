// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

// TailSocks desktop: see net/tsdial/tunnel_only.go.

import (
	"sync"

	"tailscale.com/health"
	"tailscale.com/net/tsdial"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
)

var tunnelOnlyWarnable = health.Register(&health.Warnable{
	Code:     "tailsocks-tunnel-only",
	Title:    "The tunnel's network interface cannot be used",
	Severity: health.SeverityHigh,
	Text: func(args health.Args) string {
		return "The kill switch is stopping TailSocks' own connections through the tunnel, such as DNS: " + args[health.ArgError]
	},
})

// needsTunnelOnly reports whether the TUN service's block on goos lets out
// everything that tailscaled sends. On Linux it does not: without tailscaled's
// mark it refuses the socket.
func needsTunnelOnly(goos string) bool { return goos == "darwin" || goos == "windows" }

// setTunnelOnly is called only if the TUN service blocks (TS_EXIT_GATE). The
// proxy accounts and Android have no such service.
func setTunnelOnly(g *tsdial.ExitGuard, logf logger.Logf, sys *tsd.System, goos string) {
	if !needsTunnelOnly(goos) {
		return
	}
	g.TunnelOnly = true
	g.OnTunnel = latestError(func(reason string) {
		ht := sys.HealthTracker.Get()
		if reason == "" {
			logf("exit node kill switch: the tunnel's interface can be used again")
			ht.SetHealthy(tunnelOnlyWarnable)
			return
		}
		logf("exit node kill switch: %s", reason)
		ht.SetUnhealthy(tunnelOnlyWarnable, health.Args{health.ArgError: reason})
	})
}

// latestError returns a function that takes errors without waiting and has
// report called when the reason changes, one call at a time. The last call is
// always for the last reason, or "" if there is none any more. At first there
// is none.
func latestError(report func(reason string)) func(error) {
	var mu sync.Mutex
	var last, reported string
	var busy bool
	return func(err error) {
		mu.Lock()
		defer mu.Unlock()
		last = ""
		if err != nil {
			last = err.Error()
		}
		if busy || last == reported {
			return
		}
		busy = true
		// Not here: a dial must not wait for the health tracker's lock.
		go func() {
			mu.Lock()
			defer mu.Unlock()
			for last != reported {
				now := last
				mu.Unlock()
				report(now)
				mu.Lock()
				reported = now
			}
			busy = false
		}()
	}
}
