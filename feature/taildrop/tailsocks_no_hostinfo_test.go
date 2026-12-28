// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package taildrop

import (
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
)

// A control server may send a peer without Hostinfo. It is no tvOS then, and
// listing the targets or a peer's status must not panic. (TailSocks)
func TestTargetsWithoutHostinfo(t *testing.T) {
	online := true
	peer := (&tailcfg.Node{ID: 1234, User: 2, Online: &online}).View()
	nb := noCapNodeBackend{testNodeBackend{peers: []tailcfg.NodeView{peer}}}
	e := &Extension{backendState: ipn.Running, capFileSharing: true, selfUID: 1, nodeBackendForTest: nb}

	got, err := e.FileTargets()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("another user's peer without the capability is a target: %v", got)
	}
	if st := e.taildropTargetStatus(peer, nb); st != ipnstate.TaildropTargetOwnedByOtherUser {
		t.Errorf("status %v, want %v", st, ipnstate.TaildropTargetOwnedByOtherUser)
	}
}

type noCapNodeBackend struct{ testNodeBackend }

func (noCapNodeBackend) PeerHasCap(tailcfg.NodeView, peercap.Cap) bool { return false }
