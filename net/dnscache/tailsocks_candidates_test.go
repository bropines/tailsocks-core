// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package dnscache

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

type candidatesKey struct{}

// candidates wants to see the context of the lookup.
type candidates struct {
	t     *testing.T
	asked int
	ips   []netip.Addr
}

func (*candidates) Resolved(string, []netip.Addr) {}

func (c *candidates) Candidates(ctx context.Context, host string) []netip.Addr {
	if host != "headscale.lan" || ctx.Value(candidatesKey{}) != c {
		c.t.Errorf("asked for %q, with the context of another lookup", host)
	}
	c.asked++
	return c.ips
}

// There may be several candidates. They come last, they are not cached, and
// who looks the name up decides about them. (TailSocks desktop)
func TestCandidates(t *testing.T) {
	errDNS := errors.New("no DNS")
	v6 := netip.MustParseAddr("fd00::7")
	c := &candidates{t: t, ips: []netip.Addr{publicIP, v6}}
	var dns []netip.Addr
	r := &Resolver{
		LastAddress: c,
		LookupIPForTest: func(context.Context, string) ([]netip.Addr, error) {
			if len(dns) == 0 {
				return nil, errDNS
			}
			return slices.Clone(dns), nil
		},
		LookupIPFallback: func(context.Context, string) ([]netip.Addr, error) { return nil, errDNS },
	}
	ctx := context.WithValue(t.Context(), candidatesKey{}, c)
	lookup := func(when string, asked int, want ...netip.Addr) {
		t.Helper()
		ip, ip6, all, err := r.LookupIP(ctx, "headscale.lan")
		if c.asked != asked || (err == nil) != (len(want) > 0) || !slices.Equal(all, want) ||
			len(want) > 0 && ip != want[0] || len(want) > 1 && ip6 != want[1] {
			t.Errorf("%s: %v, %v, %v, %v, asked %d times; want %v, %d", when, ip, ip6, all, err, c.asked, want, asked)
		}
	}
	lookup("nothing else works", 1, publicIP, v6)
	lookup("again, so they are not cached", 2, publicIP, v6)
	dns = []netip.Addr{lookedUp}
	lookup("DNS works again", 2, lookedUp)
	dns, c.ips = nil, nil
	lookup("there are none", 3)
}
