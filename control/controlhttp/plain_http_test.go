// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlhttp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/control/controlhttp/controlhttpserver"
	"tailscale.com/envknob"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus/eventbustest"
)

// A control server given as http:// is dialed over HTTP, whatever forces port
// 443: the app's default, and any earlier dial in the last two minutes. Both
// dials here must get through, although nothing listens on the HTTPS port.
// For the others, port 443 is forced as before.
func TestDialPlainHTTP(t *testing.T) {
	old := envknob.String("TS_FORCE_NOISE_443")
	defer envknob.Setenv("TS_FORCE_NOISE_443", old)

	for _, tt := range []struct {
		plain, force bool
		wantFirst    bool
		wantAgain    bool
	}{
		{plain: true, force: true, wantFirst: true, wantAgain: true},
		{plain: true, force: false, wantFirst: true, wantAgain: true},
		{plain: false, force: true, wantFirst: false, wantAgain: false},
		{plain: false, force: false, wantFirst: true, wantAgain: false},
	} {
		t.Run(fmt.Sprintf("plain=%v,force=%v", tt.plain, tt.force), func(t *testing.T) {
			envknob.Setenv("TS_FORCE_NOISE_443", fmt.Sprint(tt.force))
			server := key.NewMachine()
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				conn, err := controlhttpserver.AcceptHTTP(context.Background(), w, r, server, nil)
				if err != nil {
					t.Logf("accept: %v", err)
					return
				}
				conn.Close()
			}))
			defer srv.Close()
			_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			_, closedPort, _ := net.SplitHostPort(ln.Addr().String())
			ln.Close()

			bus := eventbustest.NewBus(t)
			ht := health.NewTracker(bus)
			d := tsdial.NewDialer(netmon.NewStatic())
			d.SetBus(bus)
			for i, want := range []bool{tt.wantFirst, tt.wantAgain} {
				before := requests.Load()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				conn, err := (&Dialer{
					Hostname:             "127.0.0.1",
					HTTPPort:             port,
					HTTPSPort:            closedPort,
					PlainHTTP:            tt.plain,
					MachineKey:           key.NewMachine(),
					ControlKey:           server.Public(),
					ProtocolVersion:      100,
					Dialer:               d.SystemDial,
					NetMon:               netmon.NewStatic(),
					HealthTracker:        ht,
					Logf:                 t.Logf,
					omitCertErrorLogging: true,
					proxyFunc:            func(*http.Request) (*url.URL, error) { return nil, nil },
				}).Dial(ctx)
				cancel()
				if err == nil {
					conn.Close()
				}
				if got := err == nil; got != want || (requests.Load() > before) != want {
					t.Errorf("dial %d: connected %v (%v), %d requests over HTTP; want connected %v", i+1, got, err, requests.Load()-before, want)
				}
			}
		})
	}
}
