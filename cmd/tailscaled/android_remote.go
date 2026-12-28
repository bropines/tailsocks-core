// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

// TailSocks remote management: the app's bridge serves an endpoint on
// 127.0.0.1:remoteManagementPort and learns who is calling from LocalAPI whois
// of the loopback socket netstack forwarded the peer's connection through —
// the proxy map (appctr/remote.go, remote_auth.go). In userspace-networking
// netstack terminates every connection to the node's own addresses, so that
// works. With a real TUN — the VpnService device of --tun=android-vpn, or
// tailscale0 in Root Mode — those addresses are the host stack's, and nothing
// there answers on this port.
//
// So netstack keeps this one port in those modes too, the way it keeps the
// peerAPI's, and the connection takes the same road as in
// userspace-networking: forwarded to localhost, the peer in the proxy map.
// The listener is not moved to the tailnet address instead: a host socket
// knows a caller only by a source address, and on Android the app is outside
// its own VPN, so its answers would not be routed back into the tunnel.
//
// The port is kept only while remote management is switched on. The switch is
// a file the app keeps beside the daemon's socket, so it is followed without a
// restart, and while it is off the port is the host's, as it always was.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/ipn/localapi"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/netstack"
)

const (
	// remoteManagementPort must equal RemotePort in appctr/remote.go.
	remoteManagementPort = 28115

	// remoteSwitchDir and remoteSwitchName place the switch relative to the
	// socket's directory, the app's files/: RemoteManage.kt writes it.
	remoteSwitchDir  = "remote"
	remoteSwitchName = "managed.on"

	// remoteSwitchTTL is how long the datapath trusts its last look at the
	// switch: a look is a stat, and this runs for every packet to the port.
	remoteSwitchTTL = time.Second
)

// remoteForwarder decides whether netstack keeps the remote-management port.
type remoteForwarder struct {
	logf       logger.Logf
	switchFile string
	// everyPort: netstack takes every port of the node's own addresses anyway.
	everyPort bool

	on     atomic.Bool
	readAt atomic.Int64 // freshNow of the start of the last look at the switch; 0 before the first

	looking sync.Mutex // held for a look
}

// remoteForward is the forwarder of the running netstack, for the LocalAPI.
var remoteForward atomic.Pointer[remoteForwarder]

func init() {
	localapi.Register("remote-management-port", serveRemoteManagementPort)
}

// forwardRemoteManagement makes ns keep the remote-management port of the
// node's own addresses where it otherwise leaves them to the host. Called by
// newNetstack once ProcessLocalIPs is set, before Start.
func forwardRemoteManagement(logf logger.Logf, ns *netstack.Impl) {
	if runtime.GOOS != "android" {
		return // there is none on a computer; see desktop_reach.go
	}
	f := newRemoteForwarder(logf, args.socketpath, ns.ProcessLocalIPs)
	if f == nil {
		return
	}
	ns.ProcessLocalTCPPort = f.keeps
	remoteForward.Store(f)
}

// newRemoteForwarder returns nil when there is no socket path to find the
// switch by; the port is then never kept.
func newRemoteForwarder(logf logger.Logf, socketPath string, everyPort bool) *remoteForwarder {
	if socketPath == "" {
		return nil
	}
	return &remoteForwarder{
		logf:       logf,
		switchFile: filepath.Join(filepath.Dir(socketPath), remoteSwitchDir, remoteSwitchName),
		everyPort:  everyPort,
	}
}

// keeps is netstack.Impl.ProcessLocalTCPPort.
func (f *remoteForwarder) keeps(port uint16) bool {
	if port != remoteManagementPort {
		return false
	}
	if fresh(&f.readAt, remoteSwitchTTL) {
		return f.on.Load()
	}
	return f.look()
}

// look reads the switch and remembers it for the datapath. One look at a time,
// or a slow one could replace what a later one saw; what it saw is as old as
// its start, and is there before its time is.
func (f *remoteForwarder) look() bool {
	f.looking.Lock()
	defer f.looking.Unlock()
	at := freshNow()
	fi, err := os.Stat(f.switchFile)
	on := err == nil && fi.Mode().IsRegular()
	was := f.on.Swap(on)
	f.readAt.Store(at)
	if was != on && !f.everyPort {
		if on {
			f.logf("remote management: on; netstack keeps TCP port %d of this node's addresses", remoteManagementPort)
		} else {
			f.logf("remote management: off; TCP port %d is the host's again", remoteManagementPort)
		}
	}
	return on
}

// forwarded reports whether a peer's connection to the port is forwarded to
// localhost as of now: the switch is read afresh, so the datapath agrees with
// the answer from the moment it is given. That is the switch in every mode:
// on a real TUN netstack keeps the port only while it is on, and in
// userspace-networking, where netstack has every port, the loopback guard
// lets the connection through only then (android_loopback.go).
func (f *remoteForwarder) forwarded() bool {
	return f.look()
}

// serveRemoteManagementPort answers GET /localapi/v0/remote-management-port
// with {"Port":28115,"Forwarded":true}: whether a peer's connection to that
// port of this node reaches the app's loopback listener in the daemon's
// current mode. The bridge asks rather than infer it from the mode, so a
// daemon that does not keep the port is never taken for one that does.
func serveRemoteManagementPort(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	if !h.PermitRead {
		http.Error(w, "remote-management-port access denied", http.StatusForbidden)
		return
	}
	res := struct {
		Port      int
		Forwarded bool
	}{Port: remoteManagementPort}
	if f := remoteForward.Load(); f != nil {
		res.Forwarded = f.forwarded()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(res)
}
