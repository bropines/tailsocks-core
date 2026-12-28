// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

import (
	"context"
	"expvar"
	"net"
	"net/netip"
	"os"
	"runtime"

	"tailscale.com/tsd"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/netstack"
)

func init() {
	hookNewNetstack.Set(newNetstack)
}

func newNetstack(logf logger.Logf, sys *tsd.System, onlyNetstack bool) (tsd.NetstackImpl, error) {
	ns, err := netstack.Create(logf,
		sys.Tun.Get(),
		sys.Engine.Get(),
		sys.MagicSock.Get(),
		sys.Dialer.Get(),
		sys.DNSManager.Get(),
		sys.ProxyMapper(),
	)
	if err != nil {
		return nil, err
	}
	ns.SetMetricsRegistry(sys.UserMetricsRegistry())
	// Only register debug info if we have a debug mux
	if debugMux != nil {
		expvar.Publish("netstack", ns.ExpVar())
	}

	sys.Set(ns)
	ns.ProcessLocalIPs = onlyNetstack
	if runtime.GOOS == "android" && onlyNetstack && !androidVPNMode && os.Getenv("TS_DEBUG_MTU") == "" && os.Getenv("TS_DEBUG_ENABLE_PMTUD") == "" {
		if route := os.Getenv("TS_NETROUTE_FILE"); route != "" {
			ns.SharePath = sharePathReader(route + "-share")
		}
	}
	ns.ProcessSubnets = onlyNetstack || handleSubnetsInNetstack()
	if androidVPNMode {
		// TailSocks android-vpn: a real TUN carries the apps' connections, so
		// inbound traffic to the node's own address belongs to the host stack
		// — except replies to the flows netstack itself dialed (split DNS,
		// SOCKS, Taildrive), which gVisor recognises by their endpoints.
		ns.CheckLocalTransportEndpoints = true
	}
	// TailSocks: with a real TUN netstack still keeps the app's
	// remote-management port; see android_remote.go.
	forwardRemoteManagement(logf, ns)
	handOffRemote(logf, ns, onlyNetstack) // see desktop_remote.go
	// TailSocks: and what it hands to localhost is only what the app opened;
	// see android_loopback.go.
	guardLoopback(logf, ns, sys.HealthTracker.Get())
	// TailSocks: and on Android's VPN, transparent mode; see android_vpn_egress.go.
	attachAndroidVPNEgress(logf, ns)
	// TailSocks: Taildrive for the app on a unix socket; see android_drive.go.
	serveTailSocksDrive(logf, ns)

	dialer := sys.Dialer.Get() // must be set by caller already

	// TailSocks android-vpn: the daemon's UID is excluded from the VPN, so
	// its own dials to peers must go through netstack too.
	if onlyNetstack || androidVPNMode {
		dialer.NetstackDialTCP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			// Note: don't just return ns.DialContextTCP or we'll return
			// *gonet.TCPConn(nil) instead of a nil interface which trips up
			// callers.
			tcpConn, err := ns.DialContextTCP(ctx, dst)
			if err != nil {
				return nil, err
			}
			return tcpConn, nil
		}
		dialer.NetstackDialUDP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			// Note: don't just return ns.DialContextUDP or we'll return
			// *gonet.UDPConn(nil) instead of a nil interface which trips up
			// callers.
			udpConn, err := ns.DialContextUDP(ctx, dst)
			if err != nil {
				return nil, err
			}
			return udpConn, nil
		}
	}

	return ns, nil
}
