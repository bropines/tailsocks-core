// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy

package main

import (
	"net"
	"testing"
)

// On Android the proxies listen where the app says and take no client for one
// of the desktop's local network (lan_proxy_off.go).
func TestLANProxyOffOnAndroid(t *testing.T) {
	old := lanProxyOff
	t.Cleanup(func() { lanProxyOff = old })

	lanProxyOff = false
	if ln, err := listenLoopback("0.0.0.0:0"); err == nil {
		ln.Close()
		t.Fatal("desktop: a proxy listened at 0.0.0.0")
	}

	lanProxyOff = true
	ln, err := listenLoopback("0.0.0.0:0")
	if err != nil {
		t.Fatalf("android: %v", err)
	}
	defer ln.Close()
	if cfg, err := parseLANConfig("", "pass"); cfg != nil || err != nil {
		t.Errorf("android, no TS_LAN_PROXY: %v, %v", cfg, err)
	}
	if _, err := parseLANConfig(`{"addresses":[]}`, "pass"); err == nil {
		t.Error("android: TS_LAN_PROXY was accepted")
	}

	// A client that is not on loopback: the app's own rules decide, not the
	// desktop's local network.
	c := &lanOffConn{local: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 5), Port: 48115}, remote: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 9), Port: 50000}}
	if connFromLAN(c) {
		t.Error("android: a client of the local network was taken for the desktop's")
	}
	lanProxyOff = false
	if !connFromLAN(c) {
		t.Error("desktop: a client of the local network was not seen")
	}
}

type lanOffConn struct {
	net.Conn
	local, remote net.Addr
}

func (c *lanOffConn) LocalAddr() net.Addr  { return c.local }
func (c *lanOffConn) RemoteAddr() net.Addr { return c.remote }
