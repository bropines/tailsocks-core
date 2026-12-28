// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var publicIP = netip.MustParseAddr("203.0.113.5")

// tcpPair is a real TCP connection: its near end, and the far end of it.
func tcpPair(t *testing.T) (near, far net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		got <- c
	}()
	near, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	far = <-got
	t.Cleanup(func() { near.Close(); far.Close() })
	return near, far
}

func (g *ExitGuard) numTracked() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.direct)
}

// closed reports whether the far end sees the connection end soon, and how.
func closed(far net.Conn) (bool, error) {
	far.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, err := far.Read(make([]byte, 1))
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false, nil
	}
	return err != nil, err
}

// The switch turned off, and this device itself: the very same connection.
func TestTrackLeavesOthersAlone(t *testing.T) {
	near, _ := tcpPair(t)
	var off *ExitGuard
	if c, err := off.Track(near, publicIP); c != near || err != nil {
		t.Errorf("switch off: %v, %v; want the connection itself", c, err)
	}
	g := &ExitGuard{}
	if c, err := g.Track(near, netip.MustParseAddr("127.0.0.1")); c != near || err != nil {
		t.Errorf("loopback: %v, %v; want the connection itself", c, err)
	}
	if n := g.numTracked(); n != 0 {
		t.Errorf("%d connections tracked", n)
	}
}

// Selecting an exit node ends the direct connections that it forbids, with a
// reset, and leaves the local network, if that is allowed, and the foreign
// CGNAT range alone.
func TestSelectingExitNodeClosesDirectConnections(t *testing.T) {
	for _, tt := range []struct {
		name         string
		ip           string
		lan, cgnat   bool
		routeUp      bool
		wantClosed   bool
		closeOnLANOf bool // closed when LAN access is turned off afterwards
	}{
		{"public, no route", "203.0.113.5", true, false, false, true, false},
		{"public, exit node up", "203.0.113.5", true, false, true, true, false},
		{"public IPv6", "2001:db8::5", false, false, false, true, false},
		{"LAN, not allowed", "192.168.1.5", false, false, false, true, false},
		{"LAN, allowed", "192.168.1.5", true, false, false, false, true},
		{"foreign CGNAT, allowed", "100.64.0.9", false, true, false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var closes, blocks int
			g := &ExitGuard{AllowCGNAT: tt.cgnat, OnClose: func(n int) { closes += n }, OnBlock: func() { blocks++ }}
			g.SetRoutes(func(netip.Addr) bool { return tt.routeUp }, up(tt.routeUp))
			g.SetPrefs(false, tt.lan)
			near, far := tcpPair(t)
			c, err := g.Track(near, netip.MustParseAddr(tt.ip))
			if err != nil {
				t.Fatal(err)
			}
			g.SetPrefs(false, tt.lan) // nothing changes
			if got, _ := closed(far); got {
				t.Fatal("closed without an exit node")
			}

			g.SetPrefs(true, tt.lan)
			got, how := closed(far)
			if got != tt.wantClosed || (closes == 1) != tt.wantClosed {
				t.Errorf("closed %v (%d reported), want %v", got, closes, tt.wantClosed)
			}
			if got && how == io.EOF {
				t.Error("closed in order, not reset: buffered data could still be sent")
			}
			if got {
				if _, err := c.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
					t.Errorf("write after it was closed: %v, want net.ErrClosed", err)
				}
			}
			if blocks != 0 {
				t.Error("closing was reported as a missing exit node")
			}
			if tt.closeOnLANOf {
				g.SetPrefs(true, false)
				if got, _ := closed(far); !got {
					t.Error("the LAN connection outlived LAN access")
				}
			}
			c.Close() // also after it was closed
			if n := g.numTracked(); n != 0 {
				t.Errorf("%d connections still tracked", n)
			}
		})
	}
}

// Data written just before the exit node is selected does not leave after.
func TestSelectingExitNodeDropsBufferedData(t *testing.T) {
	g := &ExitGuard{}
	g.SetPrefs(false, false)
	near, far := tcpPair(t)
	c, err := g.Track(near, publicIP)
	if err != nil {
		t.Fatal(err)
	}
	// Far does not read, so this fills both sockets' buffers and then blocks.
	var wrote atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for buf := make([]byte, 64<<10); ; {
			n, err := c.Write(buf)
			wrote.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	for last := int64(-1); last != wrote.Load(); time.Sleep(100 * time.Millisecond) {
		last = wrote.Load()
	}
	g.SetPrefs(true, false)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a blocked write was not released")
	}
	far.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, far); err == nil {
		t.Error("the far end saw an orderly end, so all buffered data was sent")
	}
}

// An exit node selected while the dial is under way: the connection is never
// handed out. Run many times, since either side may see the other first.
func TestExitNodeSelectedDuringDial(t *testing.T) {
	for range 300 {
		g := &ExitGuard{}
		g.SetRoutes(routedOnly(), up(false))
		g.SetPrefs(false, false)
		a, b := net.Pipe()
		var c net.Conn
		var err error
		var wg sync.WaitGroup
		wg.Go(func() { c, err = g.Track(a, publicIP) })
		wg.Go(func() { g.SetPrefs(true, false) })
		wg.Wait()
		b.SetReadDeadline(time.Now().Add(time.Second))
		if _, rerr := b.Read(make([]byte, 1)); rerr != io.EOF {
			t.Fatalf("still open: Track = %v, %v; read %v", c, err, rerr)
		}
		if n := g.numTracked(); n != 0 {
			t.Fatalf("%d connections still tracked", n)
		}
	}
}

// Through UserDial: what is dialed directly is closed and, over UDP, is still
// a net.PacketConn; what netstack carries is neither wrapped nor closed.
func TestUserDialTracksDirectConnections(t *testing.T) {
	ctx := context.Background()
	for _, network := range []string{"tcp", "udp"} {
		var plain net.Conn
		g := &ExitGuard{}
		g.SetRoutes(routedOnly(), up(false))
		g.SetPrefs(false, false)
		d := &Dialer{UseNetstackForIP: routedOnly("192.0.2.1"), ExitGuard: g}
		a, _ := net.Pipe()
		d.NetstackDialTCP = func(context.Context, netip.AddrPort) (net.Conn, error) { return a, nil }
		d.NetstackDialUDP = d.NetstackDialTCP
		if c, err := d.UserDial(ctx, network, "192.0.2.1:80"); c != a || err != nil {
			t.Errorf("%s through netstack: %v, %v; want the connection itself", network, c, err)
		}
		if n := g.numTracked(); n != 0 {
			t.Errorf("%s through netstack: tracked", network)
		}

		// A direct dial, to a listener through the test's system dialer.
		if network == "tcp" {
			plain, _ = tcpPair(t)
		} else {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			if plain, err = net.Dial("udp", pc.LocalAddr().String()); err != nil {
				t.Fatal(err)
			}
		}
		d.SetSystemDialerForTest(func(context.Context, string, string) (net.Conn, error) { return plain, nil })
		d.SetRoutes(nil, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}) // take SystemDial
		c, err := d.UserDial(ctx, network, "203.0.113.5:80")
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		if g.numTracked() != 1 {
			t.Errorf("%s: a direct connection is not tracked", network)
		}
		g.SetPrefs(true, false)
		if _, err := c.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Errorf("%s: write after an exit node was selected: %v", network, err)
		}
		if _, err := d.UserDial(ctx, network, "203.0.113.5:80"); !errors.Is(err, ErrExitGuard) {
			t.Errorf("%s: a new dial: %v", network, err)
		}
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	uc, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	g := &ExitGuard{}
	g.SetPrefs(false, false)
	c, err := g.Track(uc, publicIP)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.(net.PacketConn); !ok {
		t.Error("a tracked UDP connection is no net.PacketConn: the Go resolver would take it for a stream")
	}
	near, _ := tcpPair(t)
	if c, _ := g.Track(near, publicIP); c != nil {
		if _, ok := c.(net.PacketConn); ok {
			t.Error("a tracked TCP connection claims to be a net.PacketConn")
		}
		if _, ok := c.(interface{ CloseWrite() error }); !ok {
			t.Error("a tracked TCP connection cannot be half-closed")
		}
	}
}
