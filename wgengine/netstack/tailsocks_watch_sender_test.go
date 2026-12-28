// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"tailscale.com/envknob"
	"tailscale.com/net/senderwatch"
)

// Only a connection to the peerAPI can be watched, and only with the option.
func TestWatchable(t *testing.T) {
	self := netip.MustParseAddr("100.64.0.2")
	ns := makeNetstack(t, nil)
	ns.lb.ForTest().SetPeerAPIPorts(map[netip.Addr]int{self: 45678})
	var ep struct{ senderwatch.Endpoint } // nothing may be called
	c := new(gonet.TCPConn)
	for _, tt := range []struct {
		option, dst string
		want        bool
	}{
		{"", "100.64.0.2:45678", false},
		{"0", "100.64.0.2:45678", false},
		{"1", "100.64.0.2:45678", true},
		{"1", "100.64.0.2:22", false},
		{"1", "100.64.0.3:45678", false},
	} {
		t.Run(tt.option+" "+tt.dst, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_TAILDROP_WATCH_SENDER", tt.option)
			got := ns.watchable(c, ep, netip.MustParseAddrPort(tt.dst))
			if _, ok := got.(*senderwatch.Conn); ok != tt.want {
				t.Errorf("got a %T", got)
			}
		})
	}
}
