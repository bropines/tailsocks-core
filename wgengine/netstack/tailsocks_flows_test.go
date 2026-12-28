// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

// testFlows is forwardedFlows with one port that is refused at the second
// look, and one that is closed later.
type testFlows struct {
	*forwardedFlows
	refuse, close, asked atomic.Uint32
}

func newTestFlows() *testFlows {
	f := new(testFlows)
	f.forwardedFlows = &forwardedFlows{
		logf:  logger.Discard,
		allow: func(_ ipproto.Proto, port uint16) bool { return uint32(port) != f.refuse.Load() },
		closed: func() func(ipproto.Proto, uint16) bool {
			f.asked.Add(1)
			return func(_ ipproto.Proto, port uint16) bool { return uint32(port) == f.close.Load() }
		},
		poll:  10 * time.Millisecond,
		flows: map[*forwardedFlow]bool{},
	}
	return f
}

func (f *testFlows) wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		f.mu.Lock()
		done := ok()
		f.mu.Unlock()
		if done {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s: not so", what)
		}
	}
}

func TestForwardedFlows(t *testing.T) {
	f := newTestFlows()
	var ended [5]atomic.Int32
	enter := func(proto ipproto.Proto, port uint16) func() {
		return f.enter(proto, port, func() { ended[port].Add(1) })
	}
	f.refuse.Store(3)
	release1, release2, release3, release4 := enter(ipproto.TCP, 1), enter(ipproto.UDP, 2), enter(ipproto.TCP, 3), enter(ipproto.TCP, 4)
	if n := ended[3].Load(); n != 1 {
		t.Errorf("refused at the second look: ended %d times before it could pass anything, want 1", n)
	}
	release4() // it is over, so it may not be ended any more
	f.close.Store(1)
	f.wait(t, "the flow to the closed port ends", func() bool { return len(f.flows) == 2 })
	f.close.Store(4)
	time.Sleep(50 * time.Millisecond)
	for port, want := range []int32{0, 1, 0, 1, 0} {
		if n := ended[port].Load(); n != want {
			t.Errorf("port %d: ended %d times, want %d", port, n, want)
		}
	}

	release1() // again is fine
	release2()
	release3()
	for range 2 { // and again for a later flow
		f.wait(t, "nothing runs without flows", func() bool { return !f.watching })
		before := f.asked.Load()
		time.Sleep(50 * time.Millisecond)
		if n := f.asked.Load() - before; n != 0 {
			t.Errorf("asked %d more times", n)
		}
		release := enter(ipproto.UDP, 2)
		f.wait(t, "a new flow is watched", func() bool { return f.asked.Load() > before })
		release()
	}

	var none *forwardedFlows // as on Android
	none.enter(ipproto.TCP, 1, func() { t.Error("ended without a policy") })()
}

func TestEndClosedTCPFlows(t *testing.T) {
	// echo returns its port, and what it has received.
	echo := func() (uint16, *atomic.Int32) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		received := new(atomic.Int32)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					b := make([]byte, 16)
					for {
						n, err := c.Read(b)
						if err != nil {
							return
						}
						received.Add(int32(n))
						c.Write(b[:n])
					}
				}()
			}
		}()
		return uint16(ln.Addr().(*net.TCPAddr).Port), received
	}
	closing, _ := echo()
	staying, _ := echo()
	late, received := echo()

	impl := guardedNetstack(t, new(guardAllow), nil)
	f := newTestFlows()
	impl.flows = f.forwardedFlows
	dial := func(port uint16) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := impl.DialContextTCP(ctx, netip.AddrPortFrom(guardSelf4, port))
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { c.Close() })
		return c, nil
	}
	works := func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("x")); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, 1))
		return err
	}
	var conns [2]net.Conn
	for i, port := range []uint16{closing, staying} {
		c, err := dial(port)
		if err == nil {
			err = works(c)
		}
		if err != nil {
			t.Fatalf("port %d: %v", port, err)
		}
		conns[i] = c
	}
	f.close.Store(uint32(closing))
	conns[0].SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := conns[0].Read(make([]byte, 1))
	if ne, ok := err.(net.Error); err == nil || ok && ne.Timeout() {
		t.Errorf("the flow to the closed port is still there: %v", err)
	}
	if err := works(conns[1]); err != nil {
		t.Errorf("the flow to another port: %v", err)
	}
	f.wait(t, "the other flow is the only one left", func() bool { return len(f.flows) == 1 })

	// The port is closed between the guard's answer and the connection.
	f.refuse.Store(uint32(late))
	if c, err := dial(late); err == nil && works(c) == nil {
		t.Error("the flow works although its port was closed while it was connecting")
	}
	time.Sleep(100 * time.Millisecond)
	if n := received.Load(); n != 0 {
		t.Errorf("the listener behind the closed port got %d bytes", n)
	}
}

func TestEndClosedUDPFlows(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	port := func(c *net.UDPConn) uint16 { return uint16(c.LocalAddr().(*net.UDPAddr).Port) }
	closing, staying := listen(), listen()
	a := new(guardAllow)
	impl := guardedNetstack(t, a, nil)
	f := newTestFlows()
	impl.flows = f.forwardedFlows
	sport := freeUDPPort(t)
	// arrives returns from where the text arrived, if it did.
	arrives := func(to *net.UDPConn, text string, wait time.Duration) (netip.AddrPort, bool) {
		t.Helper()
		var p packet.Parsed
		p.Decode(udp4datagram(t, guardPeer, guardSelf4, sport, port(to), []byte(text)))
		if resp, _ := impl.injectInbound(&p, impl.tundev, nil); resp != filter.DropSilently {
			t.Fatalf("inject: got %v, want filter.DropSilently (netstack's)", resp)
		}
		to.SetReadDeadline(time.Now().Add(wait))
		b := make([]byte, 64)
		n, from, err := to.ReadFromUDPAddrPort(b)
		return netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), err == nil && string(b[:n]) == text
	}
	from, ok := arrives(closing, "one", 5*time.Second)
	if !ok {
		t.Fatal("the first datagram did not arrive")
	}
	if _, ok := arrives(staying, "one", 5*time.Second); !ok {
		t.Fatal("the first datagram did not arrive at the other port")
	}

	// The guard alone would let the old flow go on.
	a.list(ipproto.UDP, port(closing))
	if _, ok := arrives(closing, "two", 5*time.Second); !ok {
		t.Fatal("the old flow is not used, so the rest would prove nothing")
	}
	f.close.Store(uint32(port(closing)))
	f.wait(t, "the old flow ends", func() bool { return len(f.flows) == 1 })
	if _, ok := arrives(closing, "three", 500*time.Millisecond); ok {
		t.Error("the port is closed, but the peer still reaches it")
	}
	if _, ok := arrives(staying, "three", 5*time.Second); !ok {
		t.Error("the flow to the other port has ended too")
	}
	// What it delivered may still have to be read.
	if peer, ok := impl.PeerBehind("udp", from); !ok || peer != guardPeer {
		t.Errorf("behind the ended flow: %v, %v, want %v", peer, ok, guardPeer)
	}
}
