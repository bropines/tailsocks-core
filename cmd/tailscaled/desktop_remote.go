// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

// TailSocks desktop: remote management of this computer.
//
// On Android the app listens on 127.0.0.1 and asks whois about the source port
// of each connection (android_remote.go). On a computer other users could
// listen there instead, and get the tokens, or take a source port that stands
// for a device. Several accounts would share that port too. So here nothing
// listens. The layer asks this tailscaled for the connections, through the
// LocalAPI, and gets each one with the address that netstack knows it by:
//
//	POST tailsocks-remote-listen         a line of JSON when it is ready and
//	                                     one for each connection, until it ends
//	POST tailsocks-remote-accept?id=ID   becomes the connection, like "dial"
//
// Only who may change this node may do that, and one at a time. The end of the
// first call ends all its connections. While nobody asks, this changes nothing:
// the layer closes the port in TS_TAILNET_REACH_FILE, so that without a layer
// connections are refused and do not go to localhost.
//
// Serve on the same port comes first, see acceptTCP. There is nothing of this
// with TUN: the system then takes the connections to this node's addresses.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/ipn/localapi"
	"tailscale.com/net/netutil"
	"tailscale.com/types/logger"
	"tailscale.com/util/httpm"
	"tailscale.com/wgengine/netstack"
)

const (
	// handOffMost is how many connections may wait for the layer, and
	// handOffWait is how long each one does.
	handOffMost  = 64
	handOffWait  = 5 * time.Second
	handOffProto = "tailsocks-remote"
)

// remoteHandOff is nil with TUN.
var remoteHandOff atomic.Pointer[handOff]

func init() {
	localapi.Register("tailsocks-remote-listen", serveRemoteListen)
	localapi.Register("tailsocks-remote-accept", serveRemoteAccept)
}

// handOffRemote must be called before Start. Of a connection that this does
// not take, a hook that is already there decides.
func handOffRemote(logf logger.Logf, ns *netstack.Impl, onlyNetstack bool) {
	if runtime.GOOS == "android" || !onlyNetstack {
		return
	}
	h := &handOff{logf: logf, ownAddr: ns.OwnAddr}
	next := ns.GetTCPHandlerForFlow
	ns.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		if take, ours := h.handler(src, dst); ours {
			return take, true
		}
		if next == nil {
			return nil, false
		}
		return next(src, dst)
	}
	remoteHandOff.Store(h)
}

type handOff struct {
	logf    logger.Logf
	ownAddr func(netip.Addr) netip.Addr // see netstack's OwnAddr

	mu       sync.Mutex
	listener *handOffListener // nil: nobody asks
}

// handOffListener belongs to one call. Its maps need handOff.mu.
type handOffListener struct {
	lines   chan handOffLine
	waiting map[string]*handedOff
	taken   map[net.Conn]bool
}

type handedOff struct {
	conn  net.Conn
	timer *time.Timer
}

// handOffLine is the first line, with only Ready, or a connection.
type handOffLine struct {
	Ready bool   `json:"ready,omitzero"`
	ID    string `json:"id,omitempty"`
	Src   string `json:"src,omitempty"`
	Dst   string `json:"dst,omitempty"`
}

// handler is like netstack.Impl.GetTCPHandlerForFlow. Both addresses are those
// of the packet, whose source WireGuard has checked.
func (h *handOff) handler(src, dst netip.AddrPort) (take func(net.Conn), ours bool) {
	if dst.Port() != remoteManagementPort {
		return nil, false
	}
	h.mu.Lock()
	ln := h.listener
	h.mu.Unlock()
	if ln == nil {
		return nil, false
	}
	own := h.ownAddr(dst.Addr()) // not under mu, it takes the backend's lock
	if !own.IsValid() || dst.Addr() != own {
		return nil, false
	}
	if !src.IsValid() || src.Addr() == own {
		return nil, true // refused
	}
	return func(c net.Conn) { h.offer(ln, src, dst, c) }, true
}

// offer does not wait.
func (h *handOff) offer(ln *handOffListener, src, dst netip.AddrPort, c net.Conn) {
	var b [16]byte
	rand.Read(b[:]) // never fails
	id := hex.EncodeToString(b[:])
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.listener != ln || len(ln.waiting) >= handOffMost {
		c.Close()
		return
	}
	select {
	case ln.lines <- handOffLine{ID: id, Src: src.String(), Dst: dst.String()}:
	default: // the layer does not read
		c.Close()
		return
	}
	w := &handedOff{conn: c}
	w.timer = time.AfterFunc(handOffWait, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if ln.waiting[id] == w {
			delete(ln.waiting, id)
			c.Close()
		}
	})
	ln.waiting[id] = w
}

// accept gives up a connection once. done must be called after its end.
func (h *handOff) accept(id string) (c net.Conn, done func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ln := h.listener
	if ln == nil || ln.waiting[id] == nil {
		return nil, nil
	}
	w := ln.waiting[id]
	delete(ln.waiting, id)
	w.timer.Stop()
	ln.taken[w.conn] = true
	return w.conn, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(ln.taken, w.conn)
		w.conn.Close()
	}
}

// listen is nil if somebody else does already.
func (h *handOff) listen() *handOffListener {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.listener != nil {
		return nil
	}
	h.listener = &handOffListener{
		lines:   make(chan handOffLine, handOffMost),
		waiting: map[string]*handedOff{},
		taken:   map[net.Conn]bool{},
	}
	return h.listener
}

func (h *handOff) end(ln *handOffListener) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.listener == ln {
		h.listener = nil
	}
	for id, w := range ln.waiting {
		w.timer.Stop()
		w.conn.Close()
		delete(ln.waiting, id)
	}
	for c := range ln.taken {
		c.Close()
	}
}

// handOffFor answers for calls that are not allowed, and then returns nil.
func handOffFor(lah *localapi.Handler, w http.ResponseWriter, r *http.Request) *handOff {
	if !lah.PermitWrite {
		http.Error(w, "remote management access denied", http.StatusForbidden)
		return nil
	}
	if r.Method != httpm.POST {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return nil
	}
	h := remoteHandOff.Load()
	if h == nil {
		http.Error(w, "there is no remote management with TUN", http.StatusNotImplemented)
	}
	return h
}

func serveRemoteListen(lah *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	h := handOffFor(lah, w, r)
	if h == nil {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "the answer cannot be sent line by line", http.StatusInternalServerError)
		return
	}
	ln := h.listen()
	if ln == nil {
		http.Error(w, "another program already takes these connections", http.StatusConflict)
		return
	}
	defer h.end(ln)
	h.logf("remote management: the layer takes TCP port %d", remoteManagementPort)
	defer h.logf("remote management: the layer has left")

	w.Header().Set("Content-Type", "application/json")
	e := json.NewEncoder(w)
	for line := (handOffLine{Ready: true}); ; {
		if e.Encode(line) != nil {
			return
		}
		flusher.Flush()
		select {
		case <-r.Context().Done():
			return
		case line = <-ln.lines:
		}
	}
}

func serveRemoteAccept(lah *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	h := handOffFor(lah, w, r)
	if h == nil {
		return
	}
	if !strings.EqualFold(r.Header.Get("Connection"), "upgrade") || r.Header.Get("Upgrade") != handOffProto {
		http.Error(w, "bad upgrade", http.StatusBadRequest)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "make request over HTTP/1", http.StatusBadRequest)
		return
	}
	peer, done := h.accept(r.URL.Query().Get("id"))
	if peer == nil {
		http.Error(w, "no such connection, or not any more", http.StatusNotFound)
		return
	}
	defer done()
	w.Header().Set("Upgrade", handOffProto)
	w.Header().Set("Connection", "upgrade")
	w.WriteHeader(http.StatusSwitchingProtocols)
	conn, brw, err := hijacker.Hijack()
	if err != nil {
		h.logf("remote management: Hijack: %v", err)
		return
	}
	defer conn.Close()
	if err := brw.Flush(); err != nil {
		return
	}
	layer := netutil.NewDrainBufConn(conn, brw.Reader)

	// The end of one direction ends both, as in LocalAPI's dial.
	ended := make(chan struct{}, 2)
	go func() {
		io.Copy(layer, peer)
		ended <- struct{}{}
	}()
	go func() {
		io.Copy(peer, layer)
		ended <- struct{}{}
	}()
	<-ended
}
