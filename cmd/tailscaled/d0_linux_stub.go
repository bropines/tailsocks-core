//go:build linux && !android

// D0-desktop-stubs: the one Android-only symbol the Linux build misses.

package main

import "tailscale.com/net/netmon"

func setAndroidNetMon(*netmon.Monitor) {}
