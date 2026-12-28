// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ts2021

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/dnscache"
)

// TailSocks desktop: a server at http://localhost is dialed also while no DNS
// server answers. As on Windows, the name is in no hosts file here.
func TestLocalhostWithoutDNS(t *testing.T) {
	var requests, asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "test", http.StatusTeapot)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	nc := makeClientWithURL(t, "http://localhost:"+port)
	nc.opts.DNSCache = &dnscache.Resolver{LookupIPForTest: func(ctx context.Context, _ string) ([]netip.Addr, error) {
		asked.Add(1)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	nc.httpsPort = port // without one, a dial that fails waits for its whole time
	if _, err := nc.dial(ctx); err == nil {
		t.Error("connected to a server that refuses")
	}
	if requests.Load() == 0 || asked.Load() != 0 {
		t.Errorf("the server had %d requests, and DNS was asked %d times", requests.Load(), asked.Load())
	}
}
