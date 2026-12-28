// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

// On Android fix_android_netmon.go does this. Here the system stays honest.

package main

import "tailscale.com/hostinfo"

// The control server tells it to the other devices, so TailSocks is known
// there as TailSocks.
func init() { hostinfo.SetApp("tailsocks") }
