// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// A UDP target closed from outside — by the exit node kill switch — costs the
// association nothing: it is dialed again when that is allowed, and while it is
// refused the other targets go on.
func TestUDPTargetClosedFromOutside(t *testing.T) {
	echo := func() string {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				pc.WriteTo(buf[:n], from)
			}
		}()
		return pc.LocalAddr().String()
	}
	one, two := echo(), echo()

	var mu sync.Mutex
	conns := map[string][]net.Conn{}
	refused := map[string]bool{}
	srv := &Server{
		Logf: t.Logf,
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			if refused[addr] {
				return nil, errors.New("refused")
			}
			c, err := net.Dial(network, addr)
			if err == nil {
				conns[addr] = append(conns[addr], c)
			}
			return c, err
		},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go srv.Serve(ln)

	ctl, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	buf := make([]byte, 2048)
	ctl.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(ctl, buf[:2]); err != nil {
		t.Fatal(err)
	}
	ctl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	if _, err := io.ReadFull(ctl, buf[:10]); err != nil || buf[1] != 0 || buf[3] != 1 {
		t.Fatalf("UDP ASSOCIATE: %v, % x", err, buf[:10])
	}
	relay := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(buf[8:10]))}
	uc, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()

	ask := func(target, text string) bool {
		t.Helper()
		ua, _ := net.ResolveUDPAddr("udp", target)
		pkt := append([]byte{0, 0, 0, 1}, ua.IP.To4()...)
		pkt = binary.BigEndian.AppendUint16(pkt, uint16(ua.Port))
		uc.Write(append(pkt, text...))
		b := make([]byte, 2048)
		uc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := uc.Read(b)
		return err == nil && n > 10 && string(b[10:n]) == text
	}
	closeLast := func(addr string) {
		mu.Lock()
		defer mu.Unlock()
		list := conns[addr]
		list[len(list)-1].Close()
	}

	if !ask(one, "a1") || !ask(two, "b1") {
		t.Fatal("no answer to begin with")
	}
	closeLast(one)
	if !ask(one, "a2") {
		t.Error("the closed target was not dialed again")
	}
	if !ask(two, "b2") {
		t.Error("the other target stopped")
	}

	mu.Lock()
	refused[one] = true
	mu.Unlock()
	closeLast(one)
	if ask(one, "a3") {
		t.Error("answered by a target that may not be dialed")
	}
	if !ask(two, "b3") {
		t.Error("a refused target ended the association")
	}
	mu.Lock()
	refused[one] = false
	mu.Unlock()
	if !ask(one, "a4") {
		t.Error("the target did not come back once it was allowed")
	}
}
