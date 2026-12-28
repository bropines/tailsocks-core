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

// lastAddress records what it is told.
type lastAddress struct {
	asked    int
	resolved []netip.Addr
	has      bool
}

var (
	lastIP   = netip.MustParseAddr("192.168.1.5")
	lookedUp = netip.MustParseAddr("192.168.1.9")
	publicIP = netip.MustParseAddr("192.0.2.9")
)

func (cache *lastAddress) Resolved(_ string, ips []netip.Addr) { cache.resolved = slices.Clone(ips) }

func (cache *lastAddress) Candidates(context.Context, string) []netip.Addr {
	cache.asked++
	if !cache.has {
		return nil
	}
	return []netip.Addr{lastIP}
}

// The last address is only for when nothing else has an answer, and it stays
// out of the cache. (TailSocks desktop)
func TestLastAddressComesLast(t *testing.T) {
	errDNS, errFallback := errors.New("no DNS"), errors.New("no fallback")
	cache := &lastAddress{has: true}
	var dns, fallback []netip.Addr
	r := &Resolver{
		UseLastGood: true,
		LastAddress: cache,
		LookupIPForTest: func(context.Context, string) ([]netip.Addr, error) {
			if len(dns) == 0 {
				return nil, errDNS
			}
			return slices.Clone(dns), nil
		},
		LookupIPFallback: func(context.Context, string) ([]netip.Addr, error) {
			if len(fallback) == 0 {
				return nil, errFallback
			}
			return slices.Clone(fallback), nil
		},
	}
	lookup := func(when string, want netip.Addr, asked int) {
		t.Helper()
		ip, _, all, err := r.LookupIP(t.Context(), "headscale.lan")
		if err != nil || ip != want || len(all) != 1 || cache.asked != asked {
			t.Errorf("%s: %v, %v, %v, asked %d times; want %v, %d", when, ip, all, err, cache.asked, want, asked)
		}
	}
	lookup("nothing else works", lastIP, 1)
	dns = []netip.Addr{lookedUp}
	lookup("DNS works again", lookedUp, 1)
	if !slices.Equal(cache.resolved, dns) {
		t.Errorf("it was told of %v", cache.resolved)
	}
	dns, cache.resolved = nil, nil
	fallback = []netip.Addr{netip.MustParseAddr("192.168.1.8")}
	lookup("the fallback works", fallback[0], 1)
	if cache.resolved != nil {
		t.Error("an answer of the fallback is no ordinary lookup")
	}

	// What the cache still has comes before it.
	fallback, dns = nil, []netip.Addr{publicIP}
	lookup("a public address", publicIP, 1)
	dns = nil
	for host, entry := range r.ipCache {
		entry.expires = entry.expires.Add(-2 * r.ttl())
		r.ipCache[host] = entry
	}
	lookup("the last good address", publicIP, 1)

	r.ipCache, cache.has = nil, false
	if _, _, _, err := r.LookupIP(t.Context(), "headscale.lan"); !errors.Is(err, errFallback) || cache.asked != 2 {
		t.Errorf("without one: %v, asked %d times", err, cache.asked)
	}
}
