// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"testing"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
)

// On Windows, when the last LocalAPI request ends without Unattended,
// tailscaled switches to an empty profile (spike S2, kit 3). The kill switch
// must keep refusing then: the user selected an exit node.
func TestD8ExitGuardAfterWindowsClientLeaves(t *testing.T) {
	for _, unattended := range []bool{false, true} {
		name := "unattended off"
		if unattended {
			name = "unattended on"
		}
		t.Run(name, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_DEBUG_FAKE_GOOS", "windows")
			b := newTestLocalBackend(t)
			g := new(tsdial.ExitGuard)
			b.dialer.ExitGuard = g
			user := &ipnauth.TestActor{UID: "S-1-5-21-1", Name: "user"}

			b.SetCurrentUser(user)
			p := ipn.NewPrefs()
			p.ControlURL = "https://localhost:1/"
			p.ExitNodeID = tailcfg.StableNodeID("exit")
			p.ForceDaemon = unattended
			p.Persist = &persist.Persist{
				PrivateNodeKey: key.NewNode(),
				NodeID:         "self",
				UserProfile:    tailcfg.UserProfile{ID: 1, LoginName: "user@example.com"},
			}
			b.mu.Lock()
			err := b.pm.SetPrefs(p.View(), ipn.NetworkProfile{})
			b.setAtomicValuesFromPrefsLocked(b.pm.CurrentPrefs())
			id := b.pm.CurrentProfile().ID()
			b.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if id == "" || !g.Enforcing() {
				t.Fatalf("before: profile %q, enforcing %v; want a saved profile and true", id, g.Enforcing())
			}

			b.SetCurrentUser(nil)
			b.mu.Lock()
			after := b.pm.CurrentProfile().ID()
			b.mu.Unlock()
			t.Logf("after the client left: profile %q, enforcing %v", after, g.Enforcing())
			if unattended != (after == id) {
				t.Fatalf("profile after is %q, was %q: this test does not reproduce what Windows does", after, id)
			}
			if !g.Enforcing() {
				t.Error("LEAK: the kill switch turned itself off when the client left")
			}
		})
	}
}

// Started by itself, with no client yet and nothing Unattended, the daemon has
// the empty profile. That must not read as "no exit node".
func TestD8ExitGuardAtWindowsStart(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_FAKE_GOOS", "windows")
	b := newTestLocalBackend(t)
	g := new(tsdial.ExitGuard)
	b.dialer.ExitGuard = g
	b.mu.Lock()
	b.setAtomicValuesFromPrefsLocked(b.pm.CurrentPrefs())
	b.mu.Unlock()
	if !g.Enforcing() {
		t.Error("LEAK: no client has connected, but the kill switch is off")
	}
	// A person with no exit node: once connected, nothing is refused.
	b.SetCurrentUser(&ipnauth.TestActor{UID: "S-1-5-21-1", Name: "user"})
	b.mu.Lock()
	b.setAtomicValuesFromPrefsLocked(b.pm.CurrentPrefs())
	b.mu.Unlock()
	if g.Enforcing() {
		t.Error("a connected user without an exit node is still blocked")
	}
}

// Elsewhere an empty profile does mean that nothing is selected.
func TestD8ExitGuardEmptyProfileElsewhere(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "android"} {
		t.Run(goos, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_DEBUG_FAKE_GOOS", goos)
			b := newTestLocalBackend(t)
			g := new(tsdial.ExitGuard)
			b.dialer.ExitGuard = g
			b.mu.Lock()
			b.setAtomicValuesFromPrefsLocked(b.pm.CurrentPrefs())
			b.mu.Unlock()
			if g.Enforcing() {
				t.Error("the kill switch blocks without an exit node")
			}
		})
	}
}
