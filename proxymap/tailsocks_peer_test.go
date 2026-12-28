// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package proxymap

import (
	"net/netip"
	"testing"
	"time"
)

// Peer finds what is registered, for that protocol only, and does not wait
// when there is nothing: the SOCKS5 proxy asks for every datagram. It finds a
// flow for a while after it ended, which WhoIsIPPort does not.
func TestPeer(t *testing.T) {
	var m Mapper
	ap, one, two := netip.MustParseAddrPort("127.0.0.1:1234"), netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("100.64.0.8")
	want := func(when string, want netip.Addr) {
		t.Helper()
		if got, ok := m.Peer("udp", ap); got != want || ok != want.IsValid() {
			t.Errorf("%s: got %v, %v; want %v", when, got, ok, want)
		}
	}
	start := time.Now()
	for range 1000 {
		want("empty", netip.Addr{})
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("1000 lookups took %v", d)
	}
	m.UnregisterIPPortIdentity("udp", ap)
	want("ended without being there", netip.Addr{})

	if err := m.RegisterIPPortIdentity("udp", ap, one); err != nil {
		t.Fatal(err)
	}
	want("registered", one)
	if _, ok := m.Peer("tcp", ap); ok {
		t.Error("tcp: found the UDP flow")
	}
	m.UnregisterIPPortIdentity("udp", ap)
	want("just ended", one)
	if got, ok := m.WhoIsIPPort("udp", ap); ok {
		t.Errorf("WhoIsIPPort found an ended flow: %v", got)
	}

	// The port can be registered again at once, and is the new peer's.
	if err := m.RegisterIPPortIdentity("udp", ap, two); err != nil {
		t.Fatal(err)
	}
	want("registered again", two)
	m.UnregisterIPPortIdentity("udp", ap)
	want("ended again", two)

	k := mappingKey{"udp", ap}
	m.ended.m[k] = endedFlow{two, time.Now().Add(-endedFor - time.Second)}
	want("ended long ago", netip.Addr{})
	m.ended.pruned = time.Time{}
	other := netip.MustParseAddrPort("127.0.0.1:1235")
	m.RegisterIPPortIdentity("udp", other, one)
	m.UnregisterIPPortIdentity("udp", other)
	if _, ok := m.ended.m[k]; ok || len(m.ended.m) != 1 {
		t.Errorf("not removed: %v", m.ended.m)
	}
}
