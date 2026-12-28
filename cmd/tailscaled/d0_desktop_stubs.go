// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !linux

// D0-desktop-stubs: Android-only symbols referenced by hub patches 08/19.

package main

import (
	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/netstack"
	"tailscale.com/wgengine/router"
)

const androidVPNTunName = "android-vpn"

var androidVPNMode bool

func setAndroidNetMon(*netmon.Monitor) {}

func newAndroidVPNTUN(logger.Logf, string) (tun.Device, string, error) {
	panic("android-vpn TUN is Android-only")
}

type androidVPNRouter struct {
	router.Router
	logf logger.Logf
}

func serveTailSocksDrive(logger.Logf, *netstack.Impl) {}
