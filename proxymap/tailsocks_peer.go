// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package proxymap

import (
	"net/netip"
	"time"
)

// endedFor is how long Peer still knows a flow that has ended. What it
// delivered may not have been read yet: netstack ends a UDP flow before it
// closes its socket, and a TCP one when it can no longer write to the peer,
// whatever the proxy still has to read. It is longer than the SOCKS5 server
// waits for a handshake (10 s) or for a dial (15 s), during which it reads no
// datagrams. If a local app gets the same port within that time, Peer takes
// it for the peer, and the proxy refuses rather than lets through.
const endedFor = 20 * time.Second

type endedFlow struct {
	tsIP netip.Addr
	at   time.Time
}

type endedFlows struct {
	m      map[mappingKey]endedFlow
	pruned time.Time
}

func (e *endedFlows) add(k mappingKey, tsIP netip.Addr, now time.Time) {
	if now.Sub(e.pruned) > time.Second {
		for k, f := range e.m {
			if now.Sub(f.at) > endedFor {
				delete(e.m, k)
			}
		}
		e.pruned = now
	}
	if e.m == nil {
		e.m = make(map[mappingKey]endedFlow)
	}
	e.m[k] = endedFlow{tsIP, now}
}

// Peer is WhoIsIPPort without its wait, which for an address that stands for
// nobody lasts 180 ms, and with the flows that ended in the last endedFor.
// TailSocks: for callers that have already read data from ipport. netstack
// registers a UDP flow before it passes on its first packet, and a TCP
// connection before it passes on any of the client's data.
func (m *Mapper) Peer(proto string, ipport netip.AddrPort) (tsIP netip.Addr, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := mappingKey{proto, ipport}
	if tsIP, ok = m.m[k]; ok {
		return tsIP, true
	}
	if f, ok := m.ended.m[k]; ok && time.Since(f.at) <= endedFor {
		return f.tsIP, true
	}
	return netip.Addr{}, false
}
