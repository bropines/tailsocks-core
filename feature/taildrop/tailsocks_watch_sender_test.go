// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package taildrop

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/pipe"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
	"tailscale.com/net/senderwatch"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/util/must"
)

// Two real TCP stacks of gVisor, as in netstack, joined inside this test. So
// this checks what their keepalive does, with shorter times. It says nothing
// about WireGuard, and real daemons must check that netstack and the peerAPI
// hand the connection on.

// watchLimits are 2s in all, and 1.6s without an answer.
var watchLimits = senderwatch.Limits{Idle: 400 * time.Millisecond, Interval: 400 * time.Millisecond, Probes: 4}

// watchedHandler is a peerAPIHandler with a connection.
type watchedHandler struct {
	*peerAPIHandler
	conn *senderwatch.Conn // nil if the option is off
}

func (h watchedHandler) WatchSender() (stop func()) {
	if h.conn == nil {
		return func() {}
	}
	return h.conn.WatchSender()
}

// transfer is a file that is being received from a sender of its own.
type transfer struct {
	ext      *fakeExtension
	dir      string
	sender   *gonet.TCPConn
	receiver *senderwatch.Conn
	ep       tcpip.Endpoint // the receiver's
	stack    *stack.Stack   // the sender's
	vanish   func()         // the sender gets no packet any more
	result   chan int       // the HTTP status
}

func newWatchStack(t *testing.T, link stack.LinkEndpoint, addr tcpip.Address) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	t.Cleanup(s.Destroy)
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr.WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return s
}

// receiving starts a transfer of size bytes, of which the sender has sent
// first, and the receiver has written them.
func receiving(t *testing.T, option bool, size int64, first string) *transfer {
	t.Helper()
	dir := t.TempDir()
	m := managerOptions{Logf: t.Logf, fileOps: must.Get(newFileOps(dir))}.New()
	t.Cleanup(m.Shutdown)
	tr := &transfer{
		dir:    dir,
		ext:    &fakeExtension{logf: t.Logf, capFileSharing: true, clock: &tstest.Clock{}, taildrop: m},
		result: make(chan int, 1),
	}
	senderLink, receiverLink := pipe.New("\x02\x00\x00\x00\x00\x01", "\x02\x00\x00\x00\x00\x02", 1280)
	senderAddr, receiverAddr := tcpip.AddrFrom4([4]byte{100, 64, 0, 1}), tcpip.AddrFrom4([4]byte{100, 64, 0, 2})
	tr.stack = newWatchStack(t, senderLink, senderAddr)
	receiver := newWatchStack(t, receiverLink, receiverAddr)
	tr.vanish = func() { senderLink.Attach(nil) }

	accepted := make(chan struct{})
	forwarder := tcp.NewForwarder(receiver, 0, 1, func(r *tcp.ForwarderRequest) {
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			t.Errorf("accepting: %v", err)
			r.Complete(true)
			return
		}
		r.Complete(false)
		ep.SocketOptions().SetKeepAlive(true) // as netstack's acceptTCP
		tr.ep = ep
		tr.receiver = senderwatch.New(gonet.NewTCPConn(&wq, ep), ep, watchLimits, t.Logf)
		close(accepted)
	})
	receiver.SetTransportProtocolHandler(tcp.ProtocolNumber, forwarder.HandlePacket)
	var err error
	tr.sender, err = gonet.DialContextTCP(t.Context(), tr.stack, tcpip.FullAddress{NIC: 1, Addr: receiverAddr, Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.sender.Close() })
	<-accepted

	h := watchedHandler{peerAPIHandler: watchPeer()}
	if option {
		h.conn = tr.receiver
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		tr.result <- tr.put(h, tr.receiver, size)
	}()
	t.Cleanup(func() {
		tr.receiver.SetReadDeadline(time.Now()) // if it still reads
		<-ended
		tr.receiver.Close()
	})
	must.Get(tr.sender.Write([]byte(first)))
	deadline := time.Now().Add(10 * time.Second)
	for {
		files := m.IncomingFiles()
		if len(files) == 1 && files[0].Received == int64(len(first)) {
			return tr
		}
		if time.Now().After(deadline) {
			t.Fatalf("the transfer did not begin: %+v", files)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func watchPeer() *peerAPIHandler {
	return &peerAPIHandler{
		isSelf:   true,
		peerNode: (&tailcfg.Node{ComputedName: "some-peer-name"}).View(),
		selfNode: (&tailcfg.Node{Addresses: []netip.Prefix{netip.MustParsePrefix("100.100.100.101/32")}}).View(),
	}
}

// put is what the peerAPI does with a request, and returns its status. The
// body comes from r without HTTP around it.
func (tr *transfer) put(h watchedHandler, r io.Reader, size int64) int {
	req := httptest.NewRequest("PUT", "http://100.100.100.101:123/v0/put/file", nil)
	req.Body, req.ContentLength = io.NopCloser(io.LimitReader(r, size)), size
	rr := httptest.NewRecorder()
	handlePeerPutWithBackend(h, tr.ext, rr, req)
	return rr.Code
}

// again sends the same file name from another connection.
func (tr *transfer) again(text string) int {
	return tr.put(watchedHandler{peerAPIHandler: watchPeer()}, strings.NewReader(text), int64(len(text)))
}

func (tr *transfer) idle(t *testing.T) time.Duration {
	t.Helper()
	var idle tcpip.KeepaliveIdleOption
	if err := tr.ep.GetSockOpt(&idle); err != nil {
		t.Fatalf("the idle time: %v", err)
	}
	return time.Duration(idle)
}

// A sender that is only slow stays: it sends nothing for several times the
// limit, but its TCP answers every probe.
func TestWatchSenderKeepsSlowSender(t *testing.T) {
	tr := receiving(t, true, 6, "abc")
	if got := tr.idle(t); got != watchLimits.Idle {
		t.Errorf("while a file is received: idle %v, want %v", got, watchLimits.Idle)
	}
	before := tr.stack.Stats().TCP.ValidSegmentsReceived.Value()
	select {
	case status := <-tr.result:
		t.Fatalf("the transfer of a living sender ended with %d", status)
	case <-time.After(3 * watchLimits.Longest()):
	}
	// The control: without probes this would check nothing.
	probes := tr.stack.Stats().TCP.ValidSegmentsReceived.Value() - before
	if probes <= uint64(watchLimits.Probes) {
		t.Errorf("only %d probes reached the sender, so this does not show that its answers count", probes)
	}
	must.Get(tr.sender.Write([]byte("def")))
	select {
	case status := <-tr.result:
		if status != http.StatusOK {
			t.Fatalf("the transfer ended with %d", status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the transfer did not end")
	}
	if got := string(must.Get(os.ReadFile(filepath.Join(tr.dir, "file")))); got != "abcdef" {
		t.Errorf("the file has %q", got)
	}
	// The connection may stay open. It is as before then.
	if got := tr.idle(t); got != tcp.DefaultKeepaliveIdle {
		t.Errorf("after the file: idle %v, want %v", got, tcp.DefaultKeepaliveIdle)
	}
}

// A sender that is gone is noticed within the limit, and not before it. Then
// the same file can be sent again.
func TestWatchSenderNoticesGoneSender(t *testing.T) {
	tr := receiving(t, true, 6, "abc")
	began := time.Now()
	tr.vanish()
	if status := tr.again("again"); status != http.StatusConflict {
		t.Errorf("the name is free at once, so this checks nothing: %d", status)
	}
	select {
	case status := <-tr.result:
		took := time.Since(began)
		if status == http.StatusOK || took < time.Duration(watchLimits.Probes)*watchLimits.Interval {
			t.Errorf("it ended with %d after %v, so not because of %d probes", status, took, watchLimits.Probes)
		}
	case <-time.After(watchLimits.Longest() + time.Second): // netstack's 9 probes would take 4s
		t.Fatalf("not noticed after %v", time.Since(began))
	}
	if status := tr.again("again"); status != http.StatusOK {
		t.Fatalf("the file cannot be sent again: %d", status)
	}
	if got := string(must.Get(os.ReadFile(filepath.Join(tr.dir, "file")))); got != "again" {
		t.Errorf("the file has %q", got)
	}
}

// Off, everything is as before: the file waits, and its name is refused.
func TestWatchSenderOff(t *testing.T) {
	tr := receiving(t, false, 6, "abc")
	if got := tr.idle(t); got != tcp.DefaultKeepaliveIdle {
		t.Errorf("idle %v, want %v", got, tcp.DefaultKeepaliveIdle)
	}
	tr.vanish()
	select {
	case status := <-tr.result:
		t.Fatalf("it ended with %d", status)
	case <-time.After(watchLimits.Longest() + time.Second):
	}
	if status := tr.again("again"); status != http.StatusConflict {
		t.Errorf("the name is free: %d", status)
	}
}
