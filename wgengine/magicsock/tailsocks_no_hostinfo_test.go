// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"testing"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// A peer may come without a name and without Hostinfo. Pinging it, or naming
// it on the debug page, must not panic. (TailSocks)
func TestPingWithoutHostinfo(t *testing.T) {
	conn := newTestConn(t)
	defer conn.Close()
	if err := conn.SetPrivateKey(key.NewNode()); err != nil {
		t.Fatal(err)
	}
	peer := (&tailcfg.Node{ID: 1, Key: key.NewNode().Public()}).View()
	var got *ipnstate.PingResult
	conn.Ping(peer, &ipnstate.PingResult{}, 0, func(r *ipnstate.PingResult) { got = r })
	if got == nil || got.Err != "unknown peer" || got.NodeName != "" {
		t.Errorf("got %+v, want the error \"unknown peer\" and no name", got)
	}
	if n := peerDebugName(peer); n != "" {
		t.Errorf("debug name %q, want none", n)
	}
	named := (&tailcfg.Node{ID: 2, Hostinfo: (&tailcfg.Hostinfo{Hostname: "box"}).View()}).View()
	if n := peerDebugName(named); n != "box" {
		t.Errorf("debug name %q, want the host name", n)
	}
}
