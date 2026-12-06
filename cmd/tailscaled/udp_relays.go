// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

// TailSocks Desktop: the UDP ports that SOCKS5 opens for its clients.
//
// Each UDP ASSOCIATE opens a random port, so the layer cannot list it in the
// policy of desktop_reach.go. Instead the daemons of all accounts share a
// private folder, in which an empty file stands for each port in use. The
// file is there before the client learns its port, and goes after the port is
// closed. Each daemon looks there for every new UDP flow from the tailnet,
// without remembering the answer. After a crash the layer deletes the files.
// A flow that is older than the file ends within about a second (closes in
// desktop_reach.go). Until then it can still take the place of a client that
// has announced no port and sent nothing yet.
//
// proxyUDPSender (proxy_reach.go) does not replace this. It knows only the
// peers of its own daemon: one of another account looks like a local program.
//
// A port is open only to the peers of its own daemon, and only if its client
// is one of them and the person has opened this account's SOCKS5 proxy to the
// tailnet. udp_peers.go says what is checked then. In strict mode these ports
// stay closed too: the policy cannot list them, and a flow may outlive one.
//
// TS_UDP_RELAYS is the folder and the beginning of this daemon's file names;
// the port follows. Without it nothing is written, as on Android.

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type udpRelays struct {
	prefix string

	mu   sync.Mutex
	open map[uint16]relayUsers

	socks  atomic.Uint32             // the port of this daemon's SOCKS5 proxy, or 0
	peerAt atomic.Pointer[time.Time] // the last datagram from or for a peer, see udp_peers.go
}

// relayUsers counts the clients of a port, which can be used again before its
// last user is done.
type relayUsers struct{ all, peers int }

var ownUDPRelays = &udpRelays{prefix: os.Getenv("TS_UDP_RELAYS")}

// opened is socks5.Server.OnUDPListen.
func (r *udpRelays) opened(client net.Addr, port uint16) (closed func(), err error) {
	if r.prefix == "" {
		return func() {}, nil
	}
	peers := 0 // also if the address cannot be read: the port then stays closed
	if ap, err := netip.ParseAddrPort(client.String()); err == nil && isPeer("tcp", ap) {
		peers = 1
	}
	file := r.prefix + strconv.Itoa(int(port))
	r.mu.Lock()
	defer r.mu.Unlock()
	users := r.open[port]
	if users.all == 0 {
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			return nil, err
		}
	}
	if r.open == nil {
		r.open = map[uint16]relayUsers{}
	}
	r.open[port] = relayUsers{users.all + 1, users.peers + peers}
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		users := r.open[port]
		r.open[port] = relayUsers{users.all - 1, users.peers - peers}
		if users.all == 1 {
			delete(r.open, port)
			os.Remove(file) // if it stays, the port stays closed to the tailnet
		}
	}, nil
}

// allows reports whether a new flow from the tailnet may go to the port.
func (r *udpRelays) allows(port uint16) (bool, error) {
	// Before the folder is read: another daemon may be next to get the port.
	forPeers := r.forPeers(port)
	files, err := os.ReadDir(filepath.Dir(r.prefix))
	if err != nil {
		return false, err
	}
	number := strconv.Itoa(int(port))
	own := filepath.Base(r.prefix) + number
	for _, f := range files {
		if strings.HasSuffix(f.Name(), "."+number) && !(forPeers && f.Name() == own) {
			return false, nil
		}
	}
	return true, nil
}

// closedPorts returns the ports that belong to a relay and are not open to
// this daemon's peers. It must not be called while the policy is read.
func (r *udpRelays) closedPorts() (map[uint16]bool, error) {
	// As in allows, before the folder is read.
	forPeers := map[uint16]bool{}
	if r.openToPeers() {
		r.mu.Lock()
		for port, users := range r.open {
			forPeers[port] = users.peers == users.all
		}
		r.mu.Unlock()
	}
	files, err := os.ReadDir(filepath.Dir(r.prefix))
	if err != nil {
		return nil, err
	}
	closed := map[uint16]bool{}
	for _, f := range files {
		i := strings.LastIndexByte(f.Name(), '.') + 1
		n, err := strconv.ParseUint(f.Name()[i:], 10, 16)
		if err != nil {
			continue // not a relay's
		}
		if port := uint16(n); !forPeers[port] || f.Name()[:i] != filepath.Base(r.prefix) {
			closed[port] = true
		}
	}
	return closed, nil
}

// forPeers reports whether every client of the port is a peer of this daemon,
// and peers may use its proxy.
func (r *udpRelays) forPeers(port uint16) bool {
	r.mu.Lock()
	users := r.open[port]
	r.mu.Unlock()
	return users.all > 0 && users.peers == users.all && r.openToPeers()
}

// openToPeers reports whether the policy opens the SOCKS5 proxy to the tailnet.
func (r *udpRelays) openToPeers() bool {
	port, reach := r.socks.Load(), proxyTailnetReach.Load()
	return port != 0 && reach != nil && (*reach)(uint16(port))
}

// isPeer reports whether a peer stands behind ap, see proxyPeerBehind.
func isPeer(proto string, ap netip.AddrPort) bool {
	behind := proxyPeerBehind.Load()
	if behind == nil {
		return false
	}
	_, ok := (*behind)(proto, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	return ok
}
