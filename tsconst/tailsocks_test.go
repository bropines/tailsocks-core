// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsconst

import "testing"

func TestOwnNames(t *testing.T) {
	const official = "{37217669-42da-4657-a55b-0d995d328250}"
	if OwnName == "Tailscale" || OwnWintunGUID == official {
		t.Errorf("a name is the official client's: %q, %q", OwnName, OwnWintunGUID)
	}
	for desc, want := range map[string]bool{
		"TailSocks Tunnel":        true,
		"TailSocks Tunnel #2":     true,
		"Tailscale Tunnel":        true, // a proxy runs next to the official client
		"WireGuard Tunnel":        false,
		"Intel(R) Ethernet":       false,
		"Wintun Userspace Tunnel": false, // netmon adds it itself, netns does not
	} {
		if got := IsWintunInterfaceDesc(desc); got != want {
			t.Errorf("IsWintunInterfaceDesc(%q) = %v", desc, got)
		}
	}
	for name, want := range map[string]bool{
		"TailSocks": true, "tailsocks0": true, "Tailscale": false, "tailscale0": false, "Ethernet": false, "": false,
	} {
		if got := IsOwnInterfaceName(name); got != want {
			t.Errorf("IsOwnInterfaceName(%q) = %v", name, got)
		}
	}
	for base, want := range map[string]bool{
		"TailSocks": true, "tailsocks": true, "Tailscale": true, "tailscale": true, "state": false, "Program Files": false,
	} {
		if got := IsStateDirName(base); got != want {
			t.Errorf("IsStateDirName(%q) = %v", base, got)
		}
	}
}
