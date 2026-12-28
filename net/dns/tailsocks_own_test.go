// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"testing"

	"tailscale.com/types/dnstype"
	"tailscale.com/util/dnsname"
)

// In userspace-networking mode quad-100 answers every name: the proxies ask it
// for all of theirs (patch 39). Upstream left the trivial
// configurations to the system.
func TestCatchAllInNetstack(t *testing.T) {
	tailnet := []*dnstype.Resolver{{Addr: "192.0.2.1"}}
	for _, tt := range []struct {
		name     string
		fallback string
		cfg      Config
		want     string // the "." route's first server, or ""
	}{
		{"tailnet servers only", "", Config{DefaultResolvers: tailnet}, "192.0.2.1"},
		{"nothing, with our servers", "192.0.2.53", Config{}, "192.0.2.53"},
		{"nothing, no servers", "", Config{}, ""},
		{"our servers keep their ports", "192.0.2.53:5353", Config{}, "192.0.2.53:5353"},
		{"search domains only", "192.0.2.53", Config{SearchDomains: []dnsname.FQDN{"corp.example."}}, "192.0.2.53"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TS_DNS_FALLBACK", tt.fallback)
			m := &Manager{os: noopManager{}, goos: "linux"}
			rcfg, _, err := m.compileConfig(tt.cfg)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if rs := rcfg.Routes["."]; len(rs) > 0 {
				got = rs[0].Addr
			}
			if got != tt.want {
				t.Errorf("the \".\" route: %q, want %q (%v)", got, tt.want, rcfg.Routes)
			}
			// With a system resolver nothing changes.
			m.os = &fakeOSConfigurator{}
			if rcfg, _, _ := m.compileConfig(tt.cfg); rcfg.Routes["."] != nil {
				t.Errorf("with a system resolver: %v", rcfg.Routes)
			}
		})
	}
}
