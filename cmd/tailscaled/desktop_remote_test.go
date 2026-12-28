// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/ipn/localapi"
	"tailscale.com/wgengine/netstack"
)

var (
	handOffSelf4 = netip.MustParseAddr("100.101.102.104")
	handOffSelf6 = netip.MustParseAddr("fd7a:115c:a1e0::1")
	handOffPeer4 = netip.MustParseAddrPort("100.64.0.9:40000")
	handOffPeer6 = netip.MustParseAddrPort("[fd7a:115c:a1e0::9]:40000")
)

func testHandOff(t *testing.T) *handOff {
	return &handOff{logf: t.Logf, ownAddr: func(a netip.Addr) netip.Addr {
		if a.Is4() {
			return handOffSelf4
		}
		return handOffSelf6
	}}
}

func toSelf4() netip.AddrPort { return netip.AddrPortFrom(handOffSelf4, remoteManagementPort) }

// give is a peer that connects. It returns the peer's end.
func (h *handOff) give(t *testing.T, src, dst netip.AddrPort) net.Conn {
	t.Helper()
	take, ours := h.handler(src, dst)
	if take == nil || !ours {
		t.Fatalf("%v to %v is not taken", src, dst)
	}
	peer, ourEnd := net.Pipe()
	t.Cleanup(func() { peer.Close() })
	take(ourEnd)
	return peer
}

func (h *handOff) waiting(ln *handOffListener) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(ln.waiting)
}

func wantClosed(t *testing.T, what string, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("%s: read %d, %v; want a closed connection", what, n, err)
	}
}

// Which connections are taken, and only while somebody asks for them.
func TestHandOffWhich(t *testing.T) {
	h := testHandOff(t)
	tests := []struct {
		name        string
		src, dst    netip.AddrPort
		taken, ours bool
	}{
		{"IPv4", handOffPeer4, toSelf4(), true, true},
		{"IPv6", handOffPeer6, netip.AddrPortFrom(handOffSelf6, remoteManagementPort), true, true},
		{"another port", handOffPeer4, netip.AddrPortFrom(handOffSelf4, remoteManagementPort+1), false, false},
		{"another node's address", handOffPeer4, netip.MustParseAddrPort("100.99.99.99:28115"), false, false},
		{"a subnet", handOffPeer4, netip.MustParseAddrPort("192.0.2.1:28115"), false, false},
		{"the service address", handOffPeer4, netip.MustParseAddrPort("100.100.100.100:28115"), false, false},
		{"from this node", netip.AddrPortFrom(handOffSelf4, 40000), toSelf4(), false, true},
		{"from nobody", netip.AddrPort{}, toSelf4(), false, true},
	}
	check := func(listening bool) {
		for _, tt := range tests {
			take, ours := h.handler(tt.src, tt.dst)
			if (take != nil) != (tt.taken && listening) || ours != (tt.ours && listening) {
				t.Errorf("%s, listening %v: taken %v, ours %v", tt.name, listening, take != nil, ours)
			}
		}
	}
	check(false)
	ln := h.listen()
	check(true)
	h.ownAddr = func(netip.Addr) netip.Addr { return netip.Addr{} }
	if take, ours := h.handler(handOffPeer4, toSelf4()); take != nil || ours {
		t.Error("taken without an address of this node's own")
	}
	h.end(ln)
	check(false)
}

// A hook that is already there keeps what is not for remote management, and
// with TUN nothing changes.
func TestHandOffHook(t *testing.T) {
	old := remoteHandOff.Swap(nil)
	t.Cleanup(func() { remoteHandOff.Store(old) })

	ns := &netstack.Impl{}
	handOffRemote(t.Logf, ns, false)
	if ns.GetTCPHandlerForFlow != nil || remoteHandOff.Load() != nil {
		t.Fatal("connections can be taken with TUN")
	}
	for _, path := range []http.HandlerFunc{handOffAPI(true, serveRemoteListen), handOffAPI(true, serveRemoteAccept)} {
		rec := httptest.NewRecorder()
		if path(rec, httptest.NewRequest("POST", "/", nil)); rec.Code != http.StatusNotImplemented {
			t.Errorf("with TUN: %d", rec.Code)
		}
	}

	asked := 0
	ns.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		asked++
		return nil, true
	}
	handOffRemote(t.Logf, ns, true)
	h := remoteHandOff.Load()
	if h == nil {
		t.Fatal("nothing can be taken without TUN")
	}
	h.ownAddr = testHandOff(t).ownAddr
	if take, ours := ns.GetTCPHandlerForFlow(handOffPeer4, toSelf4()); take != nil || !ours || asked != 1 {
		t.Errorf("without a listener the other hook does not decide: %v %v, asked %d", take != nil, ours, asked)
	}
	ln := h.listen()
	defer h.end(ln)
	if take, ours := ns.GetTCPHandlerForFlow(handOffPeer4, toSelf4()); take == nil || !ours || asked != 1 {
		t.Errorf("with a listener: %v %v, the other hook was asked %d times", take != nil, ours, asked)
	}
	if _, ours := ns.GetTCPHandlerForFlow(handOffPeer4, netip.AddrPortFrom(handOffSelf4, 80)); !ours || asked != 2 {
		t.Error("the other hook has lost another port")
	}
}

// Nobody waits longer than handOffWait, and no more than handOffMost do.
func TestHandOffLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testHandOff(t)
		ln := h.listen()
		var peers []net.Conn
		var ids []string
		for range handOffMost {
			peers = append(peers, h.give(t, handOffPeer4, toSelf4()))
			ids = append(ids, (<-ln.lines).ID)
		}
		wantClosed(t, "one too many", h.give(t, handOffPeer4, toSelf4()))
		c, done := h.accept(ids[0]) // CONTROL: it waits, and then has no limit
		if c == nil {
			t.Fatal("a connection that waits cannot be accepted")
		}
		if again, _ := h.accept(ids[0]); again != nil {
			t.Fatal("accepted twice")
		}
		h.give(t, handOffPeer4, toSelf4()) // there is room again
		<-ln.lines

		time.Sleep(handOffWait - time.Millisecond)
		synctest.Wait()
		if n := h.waiting(ln); n != handOffMost {
			t.Errorf("right before the end %d wait", n)
		}
		time.Sleep(2 * time.Millisecond)
		synctest.Wait()
		if n := h.waiting(ln); n != 0 {
			t.Errorf("after the end %d wait", n)
		}
		wantClosed(t, "nobody came", peers[1])
		if c, _ := h.accept(ids[1]); c != nil {
			t.Error("accepted after its time")
		}
		handOffSend(t, "x", c, peers[0])
		done()
		wantClosed(t, "accepted and done", peers[0])
		h.end(ln)
	})
}

// A layer that does not read gets no more than the limit, also over time.
func TestHandOffNotRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testHandOff(t)
		ln := h.listen()
		defer h.end(ln)
		for range handOffMost {
			h.give(t, handOffPeer4, toSelf4())
		}
		time.Sleep(2 * handOffWait)
		synctest.Wait()
		wantClosed(t, "its line does not fit", h.give(t, handOffPeer4, toSelf4()))
		if h.waiting(ln) != 0 {
			t.Error("it waits without a line")
		}
	})
}

func handOffAPI(write bool, f localapi.LocalAPIHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f(&localapi.Handler{PermitRead: true, PermitWrite: write}, w, r)
	}
}

// handOffServer is the LocalAPI. A path that begins with /read may not write.
func handOffServer(t *testing.T) (h *handOff, url string) {
	h = testHandOff(t)
	old := remoteHandOff.Swap(h)
	mux := http.NewServeMux()
	for prefix, write := range map[string]bool{"": true, "/read": false} {
		mux.Handle(prefix+"/listen", handOffAPI(write, serveRemoteListen))
		mux.Handle(prefix+"/accept", handOffAPI(write, serveRemoteAccept))
	}
	s := httptest.NewServer(mux)
	t.Cleanup(func() {
		s.CloseClientConnections()
		s.Close()
		remoteHandOff.Store(old)
	})
	return h, s.URL
}

func handOffCall(t *testing.T, method, url, upgrade string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if upgrade != "" {
		req.Header.Set("Connection", "upgrade")
		req.Header.Set("Upgrade", upgrade)
	}
	tr := &http.Transport{} // no proxy of the environment
	t.Cleanup(tr.CloseIdleConnections)
	res, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}

type handOffStream struct {
	res *http.Response
	r   *bufio.Reader
}

func (s handOffStream) next(t *testing.T) (ln handOffLine) {
	t.Helper()
	line, err := s.r.ReadBytes('\n')
	if err == nil {
		err = json.Unmarshal(line, &ln)
	}
	if err != nil {
		t.Fatalf("the next line: %q, %v", line, err)
	}
	return ln
}

func handOffListen(t *testing.T, url string) handOffStream {
	t.Helper()
	res := handOffCall(t, "POST", url+"/listen", "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("listen: %s", res.Status)
	}
	s := handOffStream{res, bufio.NewReader(res.Body)}
	if msg := s.next(t); msg != (handOffLine{Ready: true}) {
		t.Fatalf("the first line: %+v", msg)
	}
	return s
}

func handOffAccept(t *testing.T, url, id string) io.ReadWriteCloser {
	t.Helper()
	res := handOffCall(t, "POST", url+"/accept?id="+id, handOffProto)
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("accept: %s", res.Status)
	}
	return res.Body.(io.ReadWriteCloser)
}

func handOffSend(t *testing.T, what string, from io.Writer, to io.Reader) {
	t.Helper()
	go io.WriteString(from, what)
	got := make([]byte, len(what))
	if _, err := io.ReadFull(to, got); err != nil || string(got) != what {
		t.Fatalf("got %q, %v; want %q", got, err, what)
	}
}

// The layer gets the connection with the address of its peer, once.
func TestHandOffConnection(t *testing.T) {
	h, url := handOffServer(t)
	s := handOffListen(t, url)
	peer := h.give(t, handOffPeer4, toSelf4())
	line := s.next(t)
	if line.Src != handOffPeer4.String() || line.Dst != toSelf4().String() || len(line.ID) != 32 || line.Ready {
		t.Errorf("the line: %+v", line)
	}
	other := h.give(t, handOffPeer6, netip.AddrPortFrom(handOffSelf6, remoteManagementPort))
	if msg := s.next(t); msg.Src != handOffPeer6.String() || msg.ID == line.ID {
		t.Errorf("the second line: %+v", msg)
	}

	layer := handOffAccept(t, url, line.ID)
	handOffSend(t, "a request", peer, layer)
	handOffSend(t, "an answer", layer, peer)
	if res := handOffCall(t, "POST", url+"/accept?id="+line.ID, handOffProto); res.StatusCode != http.StatusNotFound {
		t.Errorf("accepted twice: %s", res.Status)
	}
	layer.Close()
	wantClosed(t, "the layer has closed it", peer)

	// The end of the listener ends what waits, and its ID is worth nothing
	// for the next one.
	s.res.Body.Close()
	wantClosed(t, "the layer has left", other)
}

// Both ends close together, and everything ends with the listener.
func TestHandOffEnds(t *testing.T) {
	h, url := handOffServer(t)
	s := handOffListen(t, url)

	peer := h.give(t, handOffPeer4, toSelf4())
	layer := handOffAccept(t, url, s.next(t).ID)
	handOffSend(t, "hello", peer, layer) // CONTROL
	peer.Close()
	if b, err := io.ReadAll(layer); len(b) != 0 || err != nil {
		t.Errorf("the peer has closed it: %q, %v", b, err)
	}

	peer = h.give(t, handOffPeer4, toSelf4())
	layer = handOffAccept(t, url, s.next(t).ID)
	handOffSend(t, "hello", peer, layer) // CONTROL
	waiting := h.give(t, handOffPeer4, toSelf4())
	old := s.next(t).ID
	s.res.Body.Close()
	wantClosed(t, "accepted, and the layer has left", peer)
	wantClosed(t, "not accepted yet, and the layer has left", waiting)
	if b, err := io.ReadAll(layer); len(b) != 0 || err != nil {
		t.Errorf("the layer's end: %q, %v", b, err)
	}
	if take, ours := h.handler(handOffPeer4, toSelf4()); take != nil || ours {
		t.Error("still taken without a listener")
	}

	handOffListen(t, url) // CONTROL: the next layer may listen
	if res := handOffCall(t, "POST", url+"/accept?id="+old, handOffProto); res.StatusCode != http.StatusNotFound {
		t.Errorf("the ID of an older listener: %s", res.Status)
	}
}

// A connection that began with one listener is not given to the next.
func TestHandOffOldListener(t *testing.T) {
	h := testHandOff(t)
	ln := h.listen()
	take, _ := h.handler(handOffPeer4, toSelf4())
	h.end(ln)
	ln = h.listen()
	defer h.end(ln)
	peer, ourEnd := net.Pipe()
	defer peer.Close()
	take(ourEnd)
	wantClosed(t, "of the old listener", peer)
	if h.waiting(ln) != 0 || len(ln.lines) != 0 {
		t.Error("the next listener has it")
	}
}

// Who may ask, and how.
func TestHandOffRefuses(t *testing.T) {
	h, url := handOffServer(t)
	refused := func(method, path, upgrade string, want int) {
		t.Helper()
		res := handOffCall(t, method, url+path, upgrade)
		if res.StatusCode != want {
			t.Fatalf("%s %s with %q: %s, want %d", method, strings.SplitN(path, "?", 2)[0], upgrade, res.Status, want)
		}
	}
	refused("POST", "/read/listen", "", http.StatusForbidden)
	refused("GET", "/listen", "", http.StatusMethodNotAllowed)
	refused("POST", "/accept?id=x", handOffProto, http.StatusNotFound) // nobody listens

	s := handOffListen(t, url)
	refused("POST", "/listen", "", http.StatusConflict)
	peer := h.give(t, handOffPeer4, toSelf4())
	id := s.next(t).ID
	refused("POST", "/read/accept?id="+id, handOffProto, http.StatusForbidden)
	refused("GET", "/accept?id="+id, handOffProto, http.StatusMethodNotAllowed)
	refused("POST", "/accept?id="+id, "", http.StatusBadRequest)
	refused("POST", "/accept?id="+id, "ts-dial", http.StatusBadRequest)
	refused("POST", "/accept", handOffProto, http.StatusNotFound)
	refused("POST", "/accept?id="+strings.Repeat("0", 32), handOffProto, http.StatusNotFound)

	// CONTROL: none of them has taken it, or ended the first listener.
	handOffSend(t, "hello", peer, handOffAccept(t, url, id))
}
