// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"tailscale.com/types/key"
)

func TestProxyTransportFollowsExitNode(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(started)
			<-release
		}
		io.WriteString(w, "ok")
	}))
	defer srv.Close()

	var dials atomic.Int32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	d := new(Dialer)
	rt := d.ProxyTransport(dial)
	get := func(path string) {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		res, err := rt.RoundTrip(req)
		if err != nil {
			t.Error(err)
			return
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		if string(b) != "ok" || err != nil {
			t.Errorf("%s: got %q, %v", path, b, err)
		}
	}
	want := func(when string, n int32) {
		t.Helper()
		if got := dials.Load(); got != n {
			t.Fatalf("%s: %d connections made so far, want %d", when, got, n)
		}
	}

	get("/")
	get("/")
	want("before the backend is there", 1)

	var mu sync.Mutex
	var path ExitPath
	set := func(p ExitPath) { mu.Lock(); path = p; mu.Unlock() }
	d.SetExitPathFunc(func() ExitPath { mu.Lock(); defer mu.Unlock(); return path })
	get("/")
	want("no exit node", 1)

	a, b := key.NewNode().Public(), key.NewNode().Public()
	set(ExitPath{a, a})
	get("/")
	get("/")
	want("exit node selected, then kept", 2)
	set(ExitPath{b, b})
	get("/")
	want("another exit node", 3)
	set(ExitPath{b})
	get("/")
	want("its IPv6 gone", 4)

	// A request under way when the exit node is cleared finishes, and the
	// connection it used is not taken by the next one.
	done := make(chan struct{})
	go func() { defer close(done); get("/slow") }()
	<-started
	want("request under way, on the kept connection", 4)
	set(ExitPath{})
	get("/")
	want("exit node cleared", 5)
	close(release)
	<-done
	get("/")
	get("/")
	want("after the request under way finished", 5)
}
