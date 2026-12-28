// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netns

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"

	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
)

// fakeBypass stands for the tunnel and the binding.
func fakeBypass(t *testing.T, tunnelUp *bool, bound *[]string, fail error) {
	oldExists, oldBind := interfaceExists, bypassControlFor
	t.Cleanup(func() {
		interfaceExists, bypassControlFor = oldExists, oldBind
		SetTunnelBypass(t.Logf, "")
		SetEnabled(true)
	})
	interfaceExists = func(name string) bool { return name == "tailsocks-hev" && *tunnelUp }
	bypassControlFor = func(logger.Logf, *netmon.Monitor) func(string, string, syscall.RawConn) error {
		return func(network, address string, c syscall.RawConn) error {
			*bound = append(*bound, address)
			return fail
		}
	}
}

func TestTunnelBypassControl(t *testing.T) {
	var up bool
	var bound []string
	fakeBypass(t, &up, &bound, nil)
	netMon := netmon.NewStatic()
	SetEnabled(false) // userspace-networking mode

	// Upstream: no hook, and a caller's own ControlContext stays.
	own := func(context.Context, string, string, syscall.RawConn) error { return nil }
	if d := FromDialer(t.Logf, netMon, &net.Dialer{ControlContext: own}).(*net.Dialer); d.ControlContext == nil {
		t.Error("without a bypass the dialer's own ControlContext was dropped")
	}
	if NewDialer(t.Logf, netMon).(*net.Dialer).ControlContext != nil || Listener(t.Logf, netMon).Control != nil ||
		NewUnproxiedDialer(t.Logf, netMon).Control != nil {
		t.Fatal("without a bypass a socket gets a hook")
	}

	// Dialers made by FromDialer carry the bypass in ControlContext (Tailscale
	// 1.106 panics on Control there); the listener and the unproxied dialer
	// in Control.
	viaContext := func(cc func(context.Context, string, string, syscall.RawConn) error) func(string, string, syscall.RawConn) error {
		if cc == nil {
			return nil
		}
		return func(network, address string, c syscall.RawConn) error {
			return cc(context.Background(), network, address, c)
		}
	}
	SetTunnelBypass(t.Logf, "tailsocks-hev")
	controls := map[string]func(string, string, syscall.RawConn) error{
		"dialer":     viaContext(NewDialer(t.Logf, netMon).(*net.Dialer).ControlContext),
		"listener":   Listener(t.Logf, netMon).Control,
		"unproxied":  NewUnproxiedDialer(t.Logf, netMon).Control,
		"fromDialer": viaContext(FromDialer(t.Logf, netMon, &net.Dialer{}).(*net.Dialer).ControlContext),
	}
	for name, c := range controls {
		if c == nil {
			t.Fatalf("%s: no Control with a bypass", name)
		}
		bound = nil
		up = false
		if err := c("tcp4", "192.0.2.1:443", nil); err != nil || len(bound) != 0 {
			t.Errorf("%s without the tunnel: %v, bound %q", name, err, bound)
		}
		up = true
		if err := c("tcp4", "192.0.2.1:443", nil); err != nil || len(bound) != 1 {
			t.Errorf("%s with the tunnel: %v, bound %q", name, err, bound)
		}
	}
	// It is asked at each socket: the tunnel that goes stops the binding.
	SetTunnelBypass(t.Logf, "")
	bound = nil
	if err := controls["dialer"]("tcp4", "192.0.2.1:443", nil); err != nil || len(bound) != 0 {
		t.Errorf("after the bypass is off: %v, bound %q", err, bound)
	}
}

// A socket that cannot be bound is no connection, not an unbound one.
func TestTunnelBypassFailureRefuses(t *testing.T) {
	up := true
	var bound []string
	fakeBypass(t, &up, &bound, errNoBypass)
	SetEnabled(false)
	SetTunnelBypass(t.Logf, "tailsocks-hev")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := NewDialer(t.Logf, netmon.NewStatic())
	c, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err == nil {
		c.Close()
		t.Fatal("connected although the socket could not be bound")
	}
	if !errors.Is(err, errNoBypass) || len(bound) != 1 {
		t.Errorf("error %v, bound %q", err, bound)
	}
}

func TestBypassInterface(t *testing.T) {
	failed := errors.New("no route")
	for _, tc := range []struct {
		def  string
		err  error
		want string // "" is an error
	}{
		{"eth0", nil, "eth0"},
		{"wlp2s0", nil, "wlp2s0"},
		{"", nil, ""},
		{"", failed, ""},
		{"eth0", failed, ""},
		{"lo", nil, ""},
		{"tailsocks-hev", nil, ""},
		{"tailscale0", nil, ""},
	} {
		got, err := bypassInterface("tailsocks-hev", tc.def, tc.err)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%q, %v: %q, %v; want %q", tc.def, tc.err, got, err, tc.want)
		}
		if err != nil && !strings.Contains(err.Error(), "tailsocks-hev") {
			t.Errorf("%q: the reason does not name the tunnel: %v", tc.def, err)
		}
	}
}
