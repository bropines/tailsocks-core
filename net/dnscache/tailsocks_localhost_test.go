// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package dnscache

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

// TailSocks desktop: localhost is this computer, and nobody is asked. This is
// as on Windows, whose hosts file does not have the name: any question goes to
// the network, and its answer can be another computer.
func TestLocalhostIsNeverAsked(t *testing.T) {
	other := netip.MustParseAddr("192.0.2.1")
	for _, answer := range []error{nil, errors.New("no answer")} {
		asked := map[string]int{}
		ask := func(_ context.Context, host string) ([]netip.Addr, error) {
			asked[host]++
			return []netip.Addr{other}, answer
		}
		r := &Resolver{LookupIPForTest: ask, LookupIPFallback: ask, Logf: t.Logf}
		for _, host := range []string{"localhost", "LocalHost", "localhost."} {
			ip, ip6, all, err := r.LookupIP(t.Context(), host)
			if err != nil || ip != netip.MustParseAddr("127.0.0.1") || ip6 != netip.IPv6Loopback() || len(all) != 2 || all[0] != ip || all[1] != ip6 {
				t.Errorf("%s: %v, %v, %v, %v", host, ip, ip6, all, err)
			}
		}
		if len(asked) != 0 {
			t.Errorf("there were questions: %v", asked)
		}
		// Also after nothing there has answered.
		refused := errors.New("refused")
		dial := Dialer(func(context.Context, string, string) (net.Conn, error) { return nil, refused }, r)
		if _, err := dial(t.Context(), "tcp", "localhost:1"); !errors.Is(err, refused) || len(asked) != 0 {
			t.Errorf("after a failed dial: %v, asked %v", err, asked)
		}
		// CONTROL: other names are asked, also those below it, which a
		// container network can have.
		for _, host := range []string{"localhost.example", "headscale.localhost", "mylocalhost"} {
			_, _, all, _ := r.LookupIP(t.Context(), host)
			if asked[host] == 0 || answer == nil && (len(all) != 1 || all[0] != other) {
				t.Errorf("%s: asked %d times, %v", host, asked[host], all)
			}
		}
	}
}

// A server that listens only on one of the two addresses is found.
func TestDialLocalhost(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		ln, err := net.Listen("tcp", address)
		if err != nil {
			if address == "[::1]:0" {
				t.Logf("NOT CHECKED with %s: %v", address, err)
				continue
			}
			t.Fatal(err)
		}
		defer ln.Close()
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		r := &Resolver{Logf: t.Logf, LookupIPForTest: func(context.Context, string) ([]netip.Addr, error) {
			return nil, errors.New("no answer")
		}}
		c, err := Dialer(new(net.Dialer).DialContext, r)(t.Context(), "tcp", net.JoinHostPort("localhost", port))
		if err != nil {
			t.Errorf("%s: %v", address, err)
			continue
		}
		c.Close()
	}
}
