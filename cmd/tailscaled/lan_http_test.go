// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy && !ts_omit_netstack

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
)

// lanPipe is one end of a net.Pipe with other addresses. These tests have a
// fake clock and no sockets.
type lanPipe struct {
	net.Conn
	local, remote string
}

func (c lanPipe) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.local))
}

func (c lanPipe) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.remote))
}

type pipeListener chan net.Conn

func (ln pipeListener) Accept() (net.Conn, error) {
	if c, ok := <-ln; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (ln pipeListener) Close() error   { return nil }
func (ln pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

// lanHTTPTest has the HTTP proxy as tailscaled sets it up, and a site.
type lanHTTPTest struct {
	t          *testing.T
	local, lan pipeListener
	clients    []net.Conn
}

const (
	lanGood = "Proxy-Authorization: Basic c29tZW9uZTpzZWNyZXQ=\r\n" // someone:secret
	lanBad  = "Proxy-Authorization: Basic c29tZW9uZTp3cm9uZw==\r\n"
	lanLong = 10 * lanHeaderTimeout
)

// testLANHTTP runs f with a fake clock.
func testLANHTTP(t *testing.T, name string, f func(h *lanHTTPTest)) {
	t.Run(name, func(t *testing.T) {
		t.Setenv("TS_SOCKS5_USER", "someone")
		t.Setenv("TS_SOCKS5_PASS", "secret")
		synctest.Test(t, func(t *testing.T) {
			newLANTest(t, lanConfig{})
			site := make(pipeListener)
			d := tsdial.NewDialer(netmon.NewStatic())
			d.UseNetstackForIP = func(netip.Addr) bool { return true }
			d.NetstackDialTCP = func(context.Context, netip.AddrPort) (net.Conn, error) {
				a, b := net.Pipe()
				site <- b
				return lanPipe{a, "10.0.0.1:1", "192.0.2.7:80"}, nil
			}
			d.NetstackDialUDP = d.NetstackDialTCP
			h := &lanHTTPTest{t, make(pipeListener), make(pipeListener), nil}
			local, lan := newHTTPProxy(t.Logf, fakeListener{addr: "127.0.0.1:41002"}, d)
			web := &http.Server{Handler: http.HandlerFunc(lanSite)}
			go web.Serve(site)
			go local.Serve(h.local)
			go lan.Serve(h.lan)
			defer func() { // also after a Fatal
				for _, c := range h.clients {
					c.Close()
				}
				for _, ln := range []pipeListener{site, h.local, h.lan} {
					close(ln)
				}
				for _, s := range []*http.Server{web, local, lan} {
					s.Close()
				}
				time.Sleep(time.Hour) // until what waits for a timer has ended
			}()
			f(h)
		})
	})
}

// lanSite answers slowly, as the path says.
func lanSite(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Header.Get("Upgrade") == "websocket":
		c, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			panic(err)
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		io.Copy(c, buf)
	case r.URL.Path == "/download":
		for range 3 {
			io.WriteString(w, "part ")
			w.(http.Flusher).Flush()
			time.Sleep(lanLong)
		}
	default:
		b, err := io.ReadAll(r.Body)
		fmt.Fprintf(w, "got %q, %v", b, err)
	}
}

// pipe connects to ln, from the local network or from here.
func (h *lanHTTPTest) pipe(lan bool) (net.Conn, *bufio.Reader) {
	a, b := net.Pipe()
	h.clients = append(h.clients, a)
	if lan {
		h.lan <- lanPipe{b, "192.168.1.5:41002", "192.168.1.9:50000"}
	} else {
		h.local <- lanPipe{b, "127.0.0.1:41002", "127.0.0.1:50000"}
	}
	return a, bufio.NewReader(a)
}

// answer reads one answer.
func (h *lanHTTPTest) answer(br *bufio.Reader, method string) (status int, body string) {
	h.t.Helper()
	res, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		h.t.Fatal(err)
	}
	if method == "CONNECT" || res.StatusCode == http.StatusSwitchingProtocols {
		return res.StatusCode, ""
	}
	b, err := io.ReadAll(res.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return res.StatusCode, string(b)
}

// Without the password, a client of the network cannot keep its connection,
// whatever it sends or does not read. Every program here still can.
func TestLANHTTPWithoutPassword(t *testing.T) {
	const post = "POST http://192.0.2.7/ HTTP/1.1\r\nHost: x\r\n"
	const get = "GET http://192.0.2.7/ HTTP/1.1\r\nHost: x\r\n"
	for _, tt := range []struct {
		name, send string
		drip       bool // and then sends more, again and again
		deaf       bool // it does not read
	}{
		{name: "nothing"},
		{name: "half a header", send: "GET http://192.0.2.7/ HT"},
		{name: "a slow header", send: "GET http://192.0.2.7/ HTTP/1.1\r\nX: ", drip: true},
		{name: "idle after the answer", send: get + "\r\n"},
		{name: "idle after a wrong password", send: get + lanBad + "\r\n"},
		{name: "keep-alive", send: get + "Connection: keep-alive\r\nProxy-Connection: keep-alive\r\n\r\n"},
		{name: "keep-alive with HTTP/1.0", send: "GET http://192.0.2.7/ HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"},
		{name: "it does not read the answer", send: get + "\r\n", deaf: true},
		{name: "an unfinished body", send: post + "Content-Length: 100\r\n\r\nabc"},
		{name: "a slow body", send: post + "Content-Length: 100000\r\n\r\nabc", drip: true},
		{name: "a long body", send: post + "Content-Length: 10000000000\r\n\r\nabc", drip: true},
		{name: "an unfinished chunk", send: post + "Transfer-Encoding: chunked\r\n\r\n10000\r\nabc", drip: true},
		{name: "it waits for 100 Continue", send: post + "Expect: 100-continue\r\nContent-Length: 100\r\n\r\n"},
		{name: "OPTIONS *", send: "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n"},
		{name: "OPTIONS * with a slow body", send: "OPTIONS * HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nabc", drip: true},
		{name: "CONNECT", send: "CONNECT 192.0.2.7:443 HTTP/1.1\r\nHost: x\r\n\r\n", drip: true},
	} {
		testLANHTTP(t, tt.name, func(h *lanHTTPTest) {
			c, br := h.pipe(true)
			ended := make(chan struct{})
			var got []byte
			go func() {
				defer close(ended)
				if !tt.deaf {
					got, _ = io.ReadAll(br)
					return
				}
				time.Sleep(lanLong)
				c.SetReadDeadline(time.Now().Add(time.Second))
				_, err := c.Read(make([]byte, 1))
				if ne, ok := err.(net.Error); err == nil || ok && ne.Timeout() {
					h.t.Errorf("it is still there: %v", err)
				}
			}()
			go func() {
				_, err := io.WriteString(c, tt.send)
				for tt.drip && err == nil {
					time.Sleep(time.Second)
					_, err = io.WriteString(c, "a")
				}
			}()
			time.Sleep(3 * lanHeaderTimeout)
			synctest.Wait()
			select {
			case <-ended:
				if complete := strings.Contains(tt.send, "\r\n\r\n"); complete != strings.Contains(string(got), " 407 ") {
					h.t.Errorf("it got %q", got)
				}
			default:
				if !tt.deaf {
					h.t.Errorf("the connection is still open")
				}
			}
			if tt.deaf {
				<-ended
			}
			c.Close()
			<-ended
		})
	}

	// The right password before does not change that, and trying has no limit.
	testLANHTTP(t, "the password only at first", func(h *lanHTTPTest) {
		c, br := h.pipe(true)
		io.WriteString(c, get+lanGood+"\r\n")
		if status, _ := h.answer(br, "GET"); status != 200 {
			h.t.Errorf("with it: %d", status)
		}
		io.WriteString(c, get+"\r\n")
		if status, _ := h.answer(br, "GET"); status != 407 {
			h.t.Errorf("without it: %d", status)
		}
		c.SetReadDeadline(time.Now().Add(lanLong))
		if b, err := io.ReadAll(br); len(b) > 0 || err != nil {
			h.t.Errorf("and then: %q, %v", b, err)
		}
	})
	testLANHTTP(t, "no limit on trying", func(h *lanHTTPTest) {
		for n := range 101 {
			c, br := h.pipe(true)
			auth, want := lanBad, 407
			if n == 100 {
				auth, want = lanGood, 200
			}
			io.WriteString(c, get+auth+"\r\n")
			if status, _ := h.answer(br, "GET"); status != want {
				h.t.Fatalf("attempt %d: %d", n+1, status)
			}
			c.Close()
		}
	})

	testLANHTTP(t, "from here", func(h *lanHTTPTest) {
		c, br := h.pipe(false)
		io.WriteString(c, "GET http://192.0.2.7/ HT")
		time.Sleep(lanLong)
		io.WriteString(c, "TP/1.1\r\nHost: x\r\n\r\n")
		if status, _ := h.answer(br, "GET"); status != 407 {
			h.t.Errorf("without the password: %d", status)
		}
		time.Sleep(lanLong)
		go func() {
			io.WriteString(c, post+"Content-Length: 4\r\n\r\nab")
			time.Sleep(lanLong)
			io.WriteString(c, "cd")
		}()
		if status, _ := h.answer(br, "POST"); status != 407 {
			h.t.Errorf("with a slow body: %d", status)
		}
		io.WriteString(c, "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n")
		if status, _ := h.answer(br, "OPTIONS"); status != 200 {
			h.t.Errorf("OPTIONS *: %d", status)
		}
		time.Sleep(lanLong)
		io.WriteString(c, get+lanGood+"\r\n")
		if status, body := h.answer(br, "GET"); status != 200 || !strings.HasPrefix(body, "got ") {
			h.t.Errorf("with the password, on the same connection: %d %q", status, body)
		}
	})
}

// With the password nothing is limited, for both kinds of clients.
func TestLANHTTPWithPassword(t *testing.T) {
	for _, lan := range []bool{true, false} {
		run := func(name string, f func(h *lanHTTPTest, c net.Conn, br *bufio.Reader)) {
			testLANHTTP(t, fmt.Sprintf("%s, lan %v", name, lan), func(h *lanHTTPTest) {
				c, br := h.pipe(lan)
				f(h, c, br)
			})
		}
		// Each must come back after a long time.
		echo := func(h *lanHTTPTest, c net.Conn, br *bufio.Reader) {
			for _, text := range []string{"hello", "again"} {
				time.Sleep(lanLong)
				go io.WriteString(c, text)
				b := make([]byte, len(text))
				if _, err := io.ReadFull(br, b); err != nil || string(b) != text {
					h.t.Errorf("after a long time: %q, %v", b, err)
				}
			}
		}
		for name, header := range map[string]string{
			"Content-Length": "Content-Length: 4\r\n\r\n%s%s",
			"chunked":        "Transfer-Encoding: chunked\r\n\r\n2\r\n%s\r\n2\r\n%s\r\n0\r\n\r\n",
		} {
			run("an upload, "+name, func(h *lanHTTPTest, c net.Conn, br *bufio.Reader) {
				first, rest, _ := strings.Cut(fmt.Sprintf(header, "ab", "cd"), "ab")
				go func() {
					io.WriteString(c, "POST http://192.0.2.7/ HTTP/1.1\r\nHost: x\r\n"+lanGood+first+"a")
					time.Sleep(lanLong)
					io.WriteString(c, "b"+rest)
				}()
				if status, body := h.answer(br, "POST"); status != 200 || body != `got "abcd", <nil>` {
					h.t.Errorf("%d %q", status, body)
				}
			})
		}
		run("a download", func(h *lanHTTPTest, c net.Conn, br *bufio.Reader) {
			began := time.Now()
			io.WriteString(c, "GET http://192.0.2.7/download HTTP/1.1\r\nHost: x\r\n"+lanGood+"\r\n")
			if status, body := h.answer(br, "GET"); status != 200 || body != "part part part " {
				h.t.Errorf("%d %q", status, body)
			}
			if took := time.Since(began); took < 3*lanLong {
				h.t.Errorf("CONTROL: it took only %v", took)
			}
		})
		run("CONNECT", func(h *lanHTTPTest, c net.Conn, br *bufio.Reader) {
			io.WriteString(c, "CONNECT 192.0.2.7:80 HTTP/1.1\r\nHost: x\r\n"+lanGood+"\r\n")
			if status, _ := h.answer(br, "CONNECT"); status != 200 {
				h.t.Fatalf("CONNECT: %d", status)
			}
			time.Sleep(lanLong)
			io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			if status, _ := h.answer(br, "GET"); status != 101 {
				h.t.Fatalf("in the tunnel: %d", status)
			}
			echo(h, c, br)
		})
		run("a WebSocket", func(h *lanHTTPTest, c net.Conn, br *bufio.Reader) {
			io.WriteString(c, "GET http://192.0.2.7/ HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+lanGood+"\r\n")
			if status, _ := h.answer(br, "GET"); status != 101 {
				h.t.Fatalf("upgrade: %d", status)
			}
			echo(h, c, br)
		})
		run("a kept connection", func(h *lanHTTPTest, c net.Conn, br *bufio.Reader) {
			for range 3 {
				io.WriteString(c, "GET http://192.0.2.7/ HTTP/1.1\r\nHost: x\r\n"+lanGood+"\r\n")
				if status, body := h.answer(br, "GET"); status != 200 || body != `got "", <nil>` {
					h.t.Errorf("%d %q", status, body)
				}
				time.Sleep(lanLong)
			}
		})
	}
}

// The SOCKS5 proxy, as tailscaled sets it up, asks lan_proxy.go for the UDP
// port of a client of the network. The client's connection came to 127.0.0.1
// here, where nothing is open to the network, so it gets none. Without
// UDPListen it would get one, also only on 127.0.0.1.
func TestLANSOCKSUsesUDPListen(t *testing.T) {
	t.Setenv("TS_SOCKS5_USER", "someone")
	t.Setenv("TS_SOCKS5_PASS", "secret")
	ln := newLANTest(t, lanConfig{})
	ln.p.look(true)
	for remote, want := range map[string]byte{"192.168.1.9:50000": 1, "127.0.0.1:50000": 0} {
		s := newSOCKSProxy(t.Logf, fakeListener{addr: "127.0.0.1:41001"}, tsdial.NewDialer(netmon.NewStatic()))
		ln := make(pipeListener)
		go s.Serve(ln)
		c, b := net.Pipe()
		ln <- lanPipe{b, "127.0.0.1:41001", remote}
		c.SetDeadline(time.Now().Add(lanWait))
		answer := func(send string, n int) []byte {
			t.Helper()
			go io.WriteString(c, send)
			got := make([]byte, n)
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatal(err)
			}
			return got
		}
		answer("\x05\x01\x02", 2)
		if got := answer("\x01\x07someone\x06secret", 2); got[1] != 0 {
			t.Errorf("%s: the password is refused", remote)
		}
		if got := answer("\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00", 2); got[1] != want {
			t.Errorf("%s: UDP ASSOCIATE answered %d, not %d", remote, got[1], want)
		}
		c.Close()
		close(ln)
	}
}

// TS_HTTP_PROXY_AUTH=0 (Android's switch, shared patch 41) leaves the local
// HTTP proxy without the password. The local network must still give it:
// parseLANConfig opens it only with one.
func TestLANHTTPKeepsPasswordWithoutLocalAuth(t *testing.T) {
	t.Setenv("TS_HTTP_PROXY_AUTH", "0")
	const get = "GET http://192.0.2.7/ HTTP/1.1\r\nHost: x\r\n\r\n"
	testLANHTTP(t, "here, without a password", func(h *lanHTTPTest) {
		c, br := h.pipe(false)
		io.WriteString(c, get)
		if status, _ := h.answer(br, "GET"); status != http.StatusOK {
			h.t.Errorf("CONTROL: the local proxy answers %d without a password", status)
		}
	})
	testLANHTTP(t, "from the network, without a password", func(h *lanHTTPTest) {
		c, br := h.pipe(true)
		io.WriteString(c, get)
		if status, _ := h.answer(br, "GET"); status != http.StatusProxyAuthRequired {
			h.t.Errorf("the local network gets %d without a password, want %d", status, http.StatusProxyAuthRequired)
		}
	})
}
