// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/tailcfg"
)

func TestEditPrefsIf(t *testing.T) {
	lb := newTestLocalBackend(t)
	user := &ipnauth.TestActor{}
	profile := lb.CurrentProfile().ID()
	dnsIs := func(on bool) *ipn.PrefsIf {
		return &ipn.PrefsIf{Profile: profile, Prefs: ipn.MaskedPrefs{Prefs: ipn.Prefs{CorpDNS: on}, CorpDNSSet: true}}
	}
	lan := func(on bool) *ipn.MaskedPrefs {
		return &ipn.MaskedPrefs{Prefs: ipn.Prefs{ExitNodeAllowLANAccess: on}, ExitNodeAllowLANAccessSet: true}
	}
	dns := lb.Prefs().CorpDNS()

	if _, err := lb.EditPrefsIfAs(lan(true), dnsIs(dns), user); err != nil {
		t.Fatalf("the condition holds, but: %v", err)
	}
	if !lb.Prefs().ExitNodeAllowLANAccess() {
		t.Fatal("the condition holds, but the edit was not made")
	}

	// Another client changes DNS in between.
	if _, err := lb.EditPrefsAs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{CorpDNS: !dns}, CorpDNSSet: true}, user); err != nil {
		t.Fatal(err)
	}
	before := lb.Prefs()
	if _, err := lb.EditPrefsIfAs(lan(false), dnsIs(dns), user); !errors.Is(err, ipn.ErrPrefsChanged) {
		t.Fatalf("the condition does not hold, but: %v", err)
	}
	if !lb.Prefs().Equals(before) {
		t.Fatalf("a refused edit has changed the prefs: %v, before %v", lb.Prefs().Pretty(), before.Pretty())
	}
	if _, err := lb.EditPrefsIfAs(lan(false), &ipn.PrefsIf{Profile: "another"}, user); !errors.Is(err, ipn.ErrPrefsChanged) {
		t.Fatalf("another profile, but: %v", err)
	}
	if _, err := lb.EditPrefsIfAs(lan(false), &ipn.PrefsIf{Node: "another"}, user); !errors.Is(err, ipn.ErrPrefsChanged) {
		t.Fatalf("another node, but: %v", err)
	}
	if _, err := lb.EditPrefsIfAs(lan(false), nil, user); err != nil || lb.Prefs().ExitNodeAllowLANAccess() {
		t.Fatalf("without a condition it is EditPrefsAs, but: %v", err)
	}
}

func TestSetUseExitNodeEnabledIf(t *testing.T) {
	lb := newTestLocalBackend(t)
	user := &ipnauth.TestActor{}
	if _, err := lb.EditPrefsAs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{ExitNodeID: "foo"}, ExitNodeIDSet: true}, user); err != nil {
		t.Fatal(err)
	}
	exitIs := func(id tailcfg.StableNodeID) *ipn.PrefsIf {
		return &ipn.PrefsIf{Prefs: ipn.MaskedPrefs{Prefs: ipn.Prefs{ExitNodeID: id}, ExitNodeIDSet: true}}
	}
	if _, err := lb.SetUseExitNodeEnabledIf(user, false, exitIs("bar")); !errors.Is(err, ipn.ErrPrefsChanged) {
		t.Fatalf("the condition does not hold, but: %v", err)
	}
	if got := lb.Prefs().ExitNodeID(); got != "foo" {
		t.Fatalf("a refused change has set the exit node %q", got)
	}
	p, err := lb.SetUseExitNodeEnabledIf(user, false, exitIs("foo"))
	if err != nil {
		t.Fatalf("the condition holds, but: %v", err)
	}
	if p.ExitNodeID() != "" || p.InternalExitNodePrior() != "foo" {
		t.Fatalf("exit node %q, prior %q; want none and foo", p.ExitNodeID(), p.InternalExitNodePrior())
	}
}

// TestEditPrefsIfIsOneStep has many clients count in the host name, each
// from what it has read. If the check and the edit were two steps, two of
// them would write the same number, and the count would be less than the
// edits that were made.
func TestEditPrefsIfIsOneStep(t *testing.T) {
	lb := newTestLocalBackend(t)
	user := &ipnauth.TestActor{}
	name := func(n int) ipn.Prefs { return ipn.Prefs{Hostname: "n" + strconv.Itoa(n)} }
	if _, err := lb.EditPrefsAs(&ipn.MaskedPrefs{Prefs: name(0), HostnameSet: true}, user); err != nil {
		t.Fatal(err)
	}
	var made atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 40 {
				n, err := strconv.Atoi(lb.Prefs().Hostname()[1:])
				if err != nil {
					t.Error(err)
					return
				}
				_, err = lb.EditPrefsIfAs(&ipn.MaskedPrefs{Prefs: name(n + 1), HostnameSet: true},
					&ipn.PrefsIf{Prefs: ipn.MaskedPrefs{Prefs: name(n), HostnameSet: true}}, user)
				switch {
				case err == nil:
					made.Add(1)
				case !errors.Is(err, ipn.ErrPrefsChanged):
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if got, want := lb.Prefs().Hostname(), "n"+strconv.FormatInt(made.Load(), 10); got != want || made.Load() == 0 {
		t.Fatalf("host name %q after %d edits, want %q", got, made.Load(), want)
	}
}
