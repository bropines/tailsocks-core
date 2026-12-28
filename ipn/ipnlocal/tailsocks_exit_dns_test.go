// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"net/netip"
	"testing"

	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
)

// An exit node without Hostinfo serves no DNS, as far as anybody can tell.
// With an old or unknown capability version that was a panic.
func TestExitNodeDNSWithoutHostinfo(t *testing.T) {
	addrs := []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}
	nm := &netmap.NetworkMap{SelfNode: (&tailcfg.Node{Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}).View()}
	for _, tt := range []struct {
		desc     string
		cap      tailcfg.CapabilityVersion
		services []tailcfg.Service // nil: no Hostinfo at all
		want     string
	}{
		{"no Hostinfo", 0, nil, ""},
		{"an old version without Hostinfo", 25, nil, ""},
		{"no services", 0, []tailcfg.Service{}, ""},
		{"DNS in the services", 0, []tailcfg.Service{
			{Proto: tailcfg.PeerAPI4, Port: 1234}, {Proto: tailcfg.PeerAPIDNS, Port: 1},
		}, "http://100.64.0.2:1234/dns-query"},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			n := &tailcfg.Node{ID: 2, StableID: "exit", Cap: tt.cap, Addresses: addrs}
			if tt.services != nil {
				n.Hostinfo = (&tailcfg.Hostinfo{Services: tt.services}).View()
			}
			url, ok := exitNodeCanProxyDNS(nm, map[tailcfg.NodeID]tailcfg.NodeView{2: n.View()}, "exit")
			if url != tt.want || ok != (tt.want != "") {
				t.Errorf("got %q, %v; want %q", url, ok, tt.want)
			}
		})
	}
}
