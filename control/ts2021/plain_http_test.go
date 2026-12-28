// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ts2021

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/envknob"
)

// Whether HTTP comes first is up to the scheme alone, also for the hosts that
// are given an HTTPS port although a server there may have none.
func TestPlainHTTP(t *testing.T) {
	for url, want := range map[string]bool{
		"http://192.168.1.5:8080":            true,
		"http://headscale.lan:8080":          true,
		"http://headscale.local":             true,
		"http://headscale:8080":              true,
		"http://hs.tail1234.ts.net":          true,
		"http://100.64.0.1:8080":             true,
		"http://hs.example.com":              true,
		"HTTP://headscale.lan":               true,
		"https://headscale.lan":              false,
		"https://100.64.0.1:8443":            false,
		"https://controlplane.tailscale.com": false,
	} {
		if got := makeClientWithURL(t, url).plainHTTP; got != want {
			t.Errorf("%s: got %v, want %v", url, got, want)
		}
	}
}

// The URL's scheme gets to the dial: with port 443 forced, as the app does by
// default, a server given by name as http:// still sees the request.
func TestPlainHTTPIsDialed(t *testing.T) {
	old := envknob.String("TS_FORCE_NOISE_443")
	defer envknob.Setenv("TS_FORCE_NOISE_443", old)
	envknob.Setenv("TS_FORCE_NOISE_443", "true")

	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "test", http.StatusTeapot)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	nc := makeClientWithURL(t, "http://localhost:"+port)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, nc.httpsPort, _ = net.SplitHostPort(ln.Addr().String()) // as for a name
	ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := nc.dial(ctx); err == nil {
		t.Error("connected to a server that refuses")
	}
	if requests.Load() == 0 {
		t.Error("the http:// server was not asked")
	}
}
