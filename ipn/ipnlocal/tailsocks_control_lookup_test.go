// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/net/controladdr"
	"tailscale.com/net/netmon"
	"tailscale.com/types/key"
)

// A failure in one network does not let the DNS of the next one be asked.
// What changes nothing about the network keeps it. (TailSocks desktop)
func TestControlLookupLinkChange(t *testing.T) {
	controladdr.Enable(func() bool { return true })
	defer controladdr.Enable(func() bool { return false })
	controladdr.EnableLookup(func() (on, ready bool) { return true, true },
		func(context.Context, string) (string, []netip.Addr, error) {
			t.Error("a link change has asked the service")
			return "", nil, nil
		})
	defer controladdr.EnableLookup(nil, nil)

	const host = "headscale.lan"
	path := filepath.Join(t.TempDir(), controladdr.FileName)
	record := `{"url":"http://` + host + `:8080","address":"192.168.1.5","key":"` + key.NewMachine().Public().String() + `"}`
	if err := os.WriteFile(path, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	state := func(iface string, v6, expensive bool) *netmon.State {
		return &netmon.State{DefaultRouteInterface: iface, HaveV4: true, HaveV6: v6, IsExpensive: expensive}
	}
	old := state("eth0", false, true)
	for _, tt := range []struct {
		name string
		new  *netmon.State
		jump time.Duration
		keep bool
	}{
		{"nothing has changed", state("eth0", false, true), 0, true},
		{"only the price", state("eth0", false, false), 0, true},
		{"another interface", state("wlan0", false, true), 0, false},
		{"no interface", state("", false, true), 0, false},
		{"IPv6 too", state("eth0", true, true), 0, false},
		{"a short sleep", state("eth0", false, true), 20 * time.Second, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newTestLocalBackend(t)
			s := controladdr.New("http://"+host+":8080", t.Logf)
			s.Load(path)
			try := s.Try()
			if ips := s.Candidates(try.Context(t.Context()), host); len(ips) != 1 {
				t.Fatalf("the last address: %v", ips)
			}
			try.Failed(t.Context())
			if !s.Try().MayAsk() {
				t.Fatal("the failure does not count at all, so this proves nothing")
			}
			b.mu.Lock()
			b.controlAddress = s
			b.mu.Unlock()
			// The new interface cannot be used yet.
			delta, err := netmon.NewChangeDelta(old, tt.new, tt.jump, false)
			if err != nil {
				t.Fatal(err)
			}
			b.linkChange(delta)
			if got := s.Try().MayAsk(); got != tt.keep {
				t.Errorf("the failure still counts: %v, want %v", got, tt.keep)
			}
		})
	}

	b := newTestLocalBackend(t) // without an address
	delta, err := netmon.NewChangeDelta(old, state("wlan0", false, true), 0, false)
	if err != nil {
		t.Fatal(err)
	}
	b.linkChange(delta)
}
