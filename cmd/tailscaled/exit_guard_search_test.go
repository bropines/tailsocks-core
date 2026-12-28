// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"testing"

	"tailscale.com/tsd"
)

// The search domains are a leak, so only an exact "1" brings them back.
func TestExitGuardSearchDomains(t *testing.T) {
	t.Setenv("TS_EXIT_GUARD", "1")
	for value, want := range map[string]bool{"": false, "0": false, "true": false, "1": true} {
		t.Setenv("TS_EXIT_GUARD_SEARCH", value)
		g, err := newExitGuard(t.Logf, tsd.NewSystem())
		if err != nil || g.SearchDomains != want {
			t.Errorf("%q: %+v, %v; want %v", value, g, err, want)
		}
	}
}
