// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

// D0-desktop-stubs: the one Android-only symbol the Linux build misses.

package main

import "tailscale.com/net/netmon"

func setAndroidNetMon(*netmon.Monitor) {}
