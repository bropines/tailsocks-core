// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"testing"

	"tailscale.com/net/netns"
)

func TestSetTunnelBypass(t *testing.T) {
	defer netns.SetTunnelBypass(t.Logf, "")
	t.Setenv(tunnelBypassEnv, "tailsocks-hev")
	setTunnelBypass(t.Logf, true)
	if got := netns.TunnelBypass(); got != "tailsocks-hev" {
		t.Errorf("userspace mode with %s: %q", tunnelBypassEnv, got)
	}
	// A kernel TUN: netns is on and binds as upstream does.
	setTunnelBypass(t.Logf, false)
	if got := netns.TunnelBypass(); got != "" {
		t.Errorf("TUN mode: %q", got)
	}
	t.Setenv(tunnelBypassEnv, "")
	setTunnelBypass(t.Logf, true)
	if got := netns.TunnelBypass(); got != "" {
		t.Errorf("without %s: %q", tunnelBypassEnv, got)
	}
}
