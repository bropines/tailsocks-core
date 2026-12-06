// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlhttp

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus/eventbustest"
)

// TestNoHTTPSPortFailsAtOnce is about a control server at http:// on
// localhost or a private address: it has no HTTPS port to fall back to. When
// nothing listens on its HTTP port, the dial must end with that reason right
// away, not when the whole timeout is over.
func TestNoHTTPSPortFailsAtOnce(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closedPort, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()

	bus := eventbustest.NewBus(t)
	d := tsdial.NewDialer(netmon.NewStatic())
	d.SetBus(bus)
	const timeout = 5 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	_, err = (&Dialer{
		Hostname:             "127.0.0.1",
		HTTPPort:             closedPort,
		HTTPSPort:            NoPort,
		MachineKey:           key.NewMachine(),
		ControlKey:           key.NewMachine().Public(),
		ProtocolVersion:      100,
		Dialer:               d.SystemDial,
		NetMon:               netmon.NewStatic(),
		HealthTracker:        health.NewTracker(bus),
		Logf:                 t.Logf,
		omitCertErrorLogging: true,
		proxyFunc:            func(*http.Request) (*url.URL, error) { return nil, nil },
	}).Dial(ctx)
	took := time.Since(start)
	if err == nil {
		t.Fatal("connected to a closed port")
	}
	if took > timeout/2 {
		t.Errorf("the dial waited %v of %v for an HTTPS port that there is not: %v", took.Round(time.Millisecond), timeout, err)
	}
	if !strings.Contains(err.Error(), syscall.ECONNREFUSED.Error()) {
		t.Errorf("the reason is not shown: %v", err)
	}
}
