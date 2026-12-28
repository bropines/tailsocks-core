// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package netns

import (
	"context"
	"errors"
	"net"
	"testing"

	"golang.org/x/sys/unix"
	"tailscale.com/net/netmon"
)

func fakeDefaultRoute(t *testing.T, name string, err error) {
	old := defaultRouteInterface
	t.Cleanup(func() { defaultRouteInterface = old })
	defaultRouteInterface = func() (string, error) { return name, err }
}

// physical is an interface that is up and not loopback, or "".
func physical(t *testing.T) string {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			return i.Name
		}
	}
	return ""
}

func boundTo(t *testing.T, pc net.PacketConn) (dev string, mark int) {
	rc, err := pc.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var e1, e2 error
	rc.Control(func(fd uintptr) {
		dev, e1 = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		mark, e2 = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	})
	if e1 != nil || e2 != nil {
		t.Fatal(e1, e2)
	}
	return dev, mark
}

// The listener of magicsock, as the account's daemon makes it.
func TestTunnelBypassBindsToDevice(t *testing.T) {
	ifc := physical(t)
	if ifc == "" {
		t.Skip("no interface but loopback")
	}
	oldExists := interfaceExists
	t.Cleanup(func() { interfaceExists = oldExists; SetTunnelBypass(t.Logf, ""); SetEnabled(true) })
	interfaceExists = func(string) bool { return true }
	fakeDefaultRoute(t, ifc, nil)
	SetEnabled(false)
	SetTunnelBypass(t.Logf, "tailsocks-hev")

	pc, err := Listener(t.Logf, netmon.NewStatic()).ListenPacket(context.Background(), "udp4", ":0")
	if err != nil {
		// Older than 5.7 without CAP_NET_RAW: a refusal, never an unbound socket.
		if !errors.Is(err, errNoBypass) {
			t.Fatalf("not refused with the reason: %v", err)
		}
		t.Skipf("SO_BINDTODEVICE is not allowed here: %v", err)
	}
	defer pc.Close()
	dev, mark := boundTo(t, pc)
	if dev != ifc || mark != 0 {
		t.Errorf("bound to %q with mark %#x, want %q and no mark", dev, mark, ifc)
	}

	// Loopback stays unbound: hev's own way to the proxy.
	lpc, err := Listener(t.Logf, netmon.NewStatic()).ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lpc.Close()
	if dev, _ := boundTo(t, lpc); dev != "" {
		t.Errorf("a loopback socket is bound to %q", dev)
	}

	// No default route outside the tunnel: no socket.
	fakeDefaultRoute(t, "tailsocks-hev", nil)
	if pc, err := Listener(t.Logf, netmon.NewStatic()).ListenPacket(context.Background(), "udp4", ":0"); err == nil {
		pc.Close()
		t.Error("a socket without a default route outside the tunnel")
	} else if !errors.Is(err, errNoBypass) {
		t.Errorf("not refused with the reason: %v", err)
	}
}
