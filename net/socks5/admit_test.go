// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package socks5

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

type ctxKey struct{}

func greet(t *testing.T, srv *Server) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go srv.Serve(ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 0})
	return c
}

// Admit is called before the client is answered, its context gets to the
// dialer, over TCP and UDP, and release is called at the end.
func TestAdmit(t *testing.T) {
	admitted, released, dialed := make(chan net.Conn, 1), make(chan bool, 1), make(chan any, 2)
	srv := &Server{
		Logf: t.Logf,
		Admit: func(ctx context.Context, c net.Conn) (context.Context, func(), error) {
			admitted <- c
			return context.WithValue(ctx, ctxKey{}, "client"), func() { released <- true }, nil
		},
		UDPContext: func(ctx context.Context, sender netip.AddrPort) context.Context {
			if ctx.Value(ctxKey{}) != "client" || !sender.IsValid() {
				t.Errorf("UDPContext: client %v, sender %v", ctx.Value(ctxKey{}), sender)
			}
			return context.WithValue(ctx, ctxKey{}, "datagram")
		},
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed <- ctx.Value(ctxKey{})
			return nil, errors.New("test: no dial")
		},
	}
	c := greet(t, srv)
	io.ReadFull(c, make([]byte, 2))
	c.Write([]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80})
	if got := <-dialed; got != "client" {
		t.Errorf("TCP: the dialer got %v", got)
	}
	<-admitted
	<-released

	c = greet(t, srv)
	io.ReadFull(c, make([]byte, 2))
	c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	r := make([]byte, 10)
	io.ReadFull(c, r)
	u, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IP(r[4:8]), Port: int(r[8])<<8 | int(r[9])})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.Write([]byte{0, 0, 0, 1, 192, 0, 2, 1, 0, 53, 'x'})
	if got := <-dialed; got != "datagram" {
		t.Errorf("UDP: the dialer got %v", got)
	}
	// Closing the connection, as Admit may, ends the association.
	(<-admitted).Close()
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Error("the association outlived its connection")
	}
}

func TestAdmitRefuses(t *testing.T) {
	c := greet(t, &Server{
		Logf: t.Logf,
		Admit: func(context.Context, net.Conn) (context.Context, func(), error) {
			return nil, nil, errors.New("test: refused")
		},
	})
	b, err := io.ReadAll(c)
	if len(b) != 2 || b[1] != noAcceptableAuth || err != nil {
		t.Errorf("got %v, %v; want %v and the end", b, err, []byte{5, noAcceptableAuth})
	}
}

// A client whose datagrams are forwarded is told where to send them, and may
// send them from another port than it announces: forwarding can change it.
func TestUDPBindAddr(t *testing.T) {
	for _, at := range []string{"", "100.64.0.5", "fd7a:115c:a1e0::5"} {
		target := slowEcho(t)
		addr, _ := netip.ParseAddr(at)
		srv := &Server{Username: "user", Password: "secret", Logf: t.Logf, UDPBindAddr: func(context.Context) netip.Addr { return addr }}
		relay := udpAssociation(t, srv, "127.0.0.1:0", "", netip.MustParseAddrPort("0.0.0.0:9"))
		want := at
		if at == "" {
			want = "127.0.0.1"
		}
		if got := relay.IP.String(); got != want {
			t.Errorf("told to send to %s, want %s", got, want)
		}
		relay.IP = net.IPv4(127, 0, 0, 1)
		client := udpPeerTo(t, relay, target, "")
		client.ask("one")
		got := client.answer(time.Second)
		if (got == "re: one") != (at != "") {
			t.Errorf("bind %q, a datagram from another port than 9: got %q", at, got)
		}
	}
}
