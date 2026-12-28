// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios

package lanaddr

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

// What comes in on another interface does not get through. The ports are only
// on 127.0.0.1, and what is sent there comes in on lo0. So a socket that is
// bound to any other interface must not be reached, and the one that is bound
// to lo0 is the control.
func TestBoundToInterface(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var lo, other *net.Interface
	for i := range ifaces {
		if ifaces[i].Flags&net.FlagLoopback != 0 {
			lo = &ifaces[i]
		} else if ifaces[i].Flags&net.FlagUp != 0 && other == nil {
			other = &ifaces[i]
		}
	}
	if lo == nil || other == nil {
		t.Skip("there are no two interfaces")
	}
	for _, tt := range []struct {
		on *net.Interface
		ok bool
	}{{lo, true}, {other, false}} {
		i := Interface{Name: tt.on.Name, Index: tt.on.Index, Up: true}
		lc := listenConfig(i)
		ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		c, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
		if (err == nil) != tt.ok {
			t.Errorf("TCP, bound to %s: %v", i.Name, err)
		}
		if err == nil {
			c.Close()
		}
		ln.Close()

		pc, err := listenUDP(context.Background(), i, netip.MustParseAddr("127.0.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		u, err := net.Dial("udp4", pc.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		u.Write([]byte("hello"))
		pc.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 16)
		n, from, err := pc.ReadFrom(b)
		if (err == nil) != tt.ok || tt.ok && (string(b[:n]) != "hello" || from.String() != u.LocalAddr().String()) {
			t.Errorf("UDP, bound to %s: %q from %v, %v", i.Name, b[:n], from, err)
		}
		u.Close()
		pc.Close()
	}
}
