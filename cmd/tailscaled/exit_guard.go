// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

// TailSocks: the exit node kill switch, see net/tsdial/exit_guard.go. The
// app's switch arrives as environment variables, read at start:
//
//	TS_EXIT_GUARD=1        the switch is on; anything else is off
//	TS_EXIT_GUARD_EXPECT=1 the app will set an exit node once the daemon answers
//	TS_EXIT_GUARD_DNS=1    public names may be asked directly when the exit node's way fails
//	TS_EXIT_GUARD_CGNAT=1  unknown 100.64.0.0/10 addresses may be dialed directly
//	TS_EXIT_GUARD_ALLOW=…  networks that are dialed directly, comma-separated; see
//	                       net/tsdial/exit_allow.go. If one is wrong, tailscaled
//	                       does not start
//	TS_EXIT_GUARD_SEARCH=1 the system's search domains are also added to public
//	                       names that may be asked directly
//	TS_EXIT_GUARD_BEFORE_ROUTES=1
//	                       with a kernel TUN, tailscaled may dial directly while the
//	                       system was not given the route. Not for what
//	                       net/tsdial/tunnel_only.go keeps in the tunnel
//
// In Root Mode, whose kernel TUN carries the apps' traffic past every dial, it
// also keeps unreachable routes under the exit node's (net/exitblock).
//
// While it refuses connections for want of an exit node it says so through a
// health warning, which the app shows, and in the log.

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"tailscale.com/health"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/net/exitallow"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
)

// exitGuardWarnable's code is known to the app (ui/StatusParts.kt).
var exitGuardWarnable = health.Register(&health.Warnable{
	Code:     "tailsocks-exit-guard",
	Title:    "Exit node unavailable, traffic blocked",
	Severity: health.SeverityHigh,
	Text: health.StaticMessage("The kill switch is blocking connections because there is no route " +
		"through the selected exit node. Choose another exit node, or turn it off."),
})

// exitGuardDNSWarnable's code is known to the app too.
var exitGuardDNSWarnable = health.Register(&health.Warnable{
	Code:     "tailsocks-exit-guard-dns",
	Title:    "DNS goes around the exit node",
	Severity: health.SeverityMedium,
	Text: health.StaticMessage("DNS does not work through the exit node, so names are looked up directly, " +
		"as allowed in the settings. The DNS server can see them and this device's address."),
})

// exitGuardDNSQuiet is how long after the last direct question its warning stays.
const exitGuardDNSQuiet = time.Minute

// exitGuardPoll is how often a warning in force is checked for being over.
const exitGuardPoll = 2 * time.Second

// runtimeExitGuard holds the live ExitGuard instance so tailsocks-runtime can
// toggle or reconfigure it without restarting tailscaled.
var runtimeExitGuard atomic.Pointer[tsdial.ExitGuard]

// newExitGuard returns the kill switch, always non-nil so it can be toggled
// or reconfigured at runtime. When TS_EXIT_GUARD is not "1", the returned guard
// starts disabled (a zero-overhead no-op).
func newExitGuard(logf logger.Logf, sys *tsd.System) (*tsdial.ExitGuard, error) {
	enabled := os.Getenv("TS_EXIT_GUARD") == "1"
	var allow []netip.Prefix
	if enabled {
		var err error
		allow, err = exitallow.Parse(os.Getenv("TS_EXIT_GUARD_ALLOW"))
		if err != nil {
			return nil, fmt.Errorf("the networks allowed beside the exit node kill switch (TS_EXIT_GUARD_ALLOW): %w", err)
		}
	} else if raw := os.Getenv("TS_EXIT_GUARD_ALLOW"); raw != "" {
		if parsed, err := exitallow.Parse(raw); err == nil {
			allow = parsed
		} else {
			logf("exit node kill switch: ignoring invalid TS_EXIT_GUARD_ALLOW while off: %v", err)
		}
	}
	g := &tsdial.ExitGuard{
		Allow:      allow,
		AllowCGNAT: os.Getenv("TS_EXIT_GUARD_CGNAT") == "1",
		DirectDNS:  os.Getenv("TS_EXIT_GUARD_DNS") == "1",
		Resolvers:  exitGuardResolvers(os.Getenv("TS_DNS_FALLBACK")),
	}
	g.SearchDomains = os.Getenv("TS_EXIT_GUARD_SEARCH") == "1"
	// On Android the dialer is not given the routes (resolver.ShouldUseRoutes
	// wants the user-dial-routes node attribute there), so a dial that Root
	// Mode's kernel TUN carries could never be found to go into it: it goes out
	// as before 93, through the system's routes.
	g.BeforeRoutes = runtime.GOOS == "android" || os.Getenv("TS_EXIT_GUARD_BEFORE_ROUTES") == "1"
	g.SetEnabled(enabled)
	g.OnDirectDNS = directDNSWarning(logf, sys)
	g.OnClose = func(n int) {
		logf("exit node kill switch: closed %d direct connection(s) that are no longer allowed", n)
	}
	if enabled && os.Getenv("TS_EXIT_GUARD_EXPECT") == "1" {
		g.ExpectExitNode()
	}
	// TailSocks desktop: the TUN service blocks before an exit node is used;
	// see exit_gate.go.
	if enabled {
		if socket := os.Getenv("TS_EXIT_GATE"); socket != "" {
			g.Gate = newExitGate(logf, socket).set
			logf("exit node kill switch: the TUN service at %s blocks before an exit node is used", socket)
			setTunnelOnly(g, logf, sys, runtime.GOOS) // see tunnel_only.go
			enableControlAddress(g, logf, socket)     // see control_address.go
			enableControlLookup(socket)               // see control_lookup.go
		}
	}
	var warning atomic.Bool
	g.OnBlock = func() {
		if !warning.CompareAndSwap(false, true) {
			return
		}
		// Not here: a dial must not wait for the health tracker's lock.
		go func() {
			ht := sys.HealthTracker.Get()
			ht.SetUnhealthy(exitGuardWarnable, nil)
			logf("exit node kill switch: blocking, there is no route through the selected exit node")
			for g.Enforcing() && !g.ExitRouteUp() {
				time.Sleep(exitGuardPoll)
			}
			ht.SetHealthy(exitGuardWarnable)
			logf("exit node kill switch: no longer blocking")
			warning.Store(false)
		}()
	}
	if runtime.GOOS == "android" && strings.HasPrefix(args.tunname, "tailscale") {
		// One at a time, and always the latest state: a channel with room for
		// one signal is enough, as the routes follow Enforcing, not the signal.
		changed := make(chan struct{}, 1)
		g.OnState = func() {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
		go func() {
			for range changed {
				on := g.Enforcing()
				errV4, errV6 := setExitBlock(on)
				logf("exit node kill switch: unreachable routes on=%v, IPv4 error: %v, IPv6 error: %v", on, errV4, errV6)
			}
		}()
	}
	switch {
	case enabled && len(allow) > 0:
		logf("exit node kill switch: on, not for %v", allow)
	case enabled:
		logf("exit node kill switch: on")
	default:
		logf("exit node kill switch: off (available for runtime toggle)")
	}
	return g, nil
}

// directDNSWarning returns an OnDirectDNS that keeps a warning up while names
// are asked directly, and logs its start and end — never the names.
func directDNSWarning(logf logger.Logf, sys *tsd.System) func() {
	var last atomic.Int64 // Unix nanoseconds
	var shown atomic.Bool
	return func() {
		last.Store(time.Now().UnixNano())
		if !shown.CompareAndSwap(false, true) {
			return
		}
		go func() {
			ht := sys.HealthTracker.Get()
			ht.SetUnhealthy(exitGuardDNSWarnable, nil)
			logf("exit node kill switch: DNS failed through the exit node, asking directly (allowed in the settings)")
			for {
				left := exitGuardDNSQuiet - time.Since(time.Unix(0, last.Load()))
				if left <= 0 {
					break
				}
				time.Sleep(left)
			}
			ht.SetHealthy(exitGuardDNSWarnable)
			logf("exit node kill switch: no direct DNS questions for %v", exitGuardDNSQuiet)
			shown.Store(false)
		}()
	}
}

// attachExitGuard gives g the backend's routes and names.
func attachExitGuard(g *tsdial.ExitGuard, lb *ipnlocal.LocalBackend) {
	g.SetPublicName(lb.PublicDNSName)
	g.SetTailnet(lb.TailnetAddr)
	g.SetRoutes(lb.RoutedByTailscale, lb.ExitRouteUp)
}

// exitGuardResolvers parses TS_DNS_FALLBACK as net/dns/noop.go reads it.
func exitGuardResolvers(list string) (out []netip.AddrPort) {
	for s := range strings.SplitSeq(list, ",") {
		s = strings.TrimSpace(s)
		ipp, err := netip.ParseAddrPort(s)
		if err != nil {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			ipp = netip.AddrPortFrom(ip, 53)
		}
		if ip := ipp.Addr(); ip == tsaddr.TailscaleServiceIP() || ip == tsaddr.TailscaleServiceIPv6() {
			continue
		}
		out = append(out, ipp)
	}
	return out
}
