// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"testing"

	"tailscale.com/tsd"
)

// Direct dials before the routes are a leak, so only an exact "1" allows them.
func TestExitGuardBeforeRoutes(t *testing.T) {
	t.Setenv("TS_EXIT_GUARD", "1")
	for value, want := range map[string]bool{"": false, "0": false, "true": false, "1": true} {
		t.Setenv("TS_EXIT_GUARD_BEFORE_ROUTES", value)
		g, err := newExitGuard(t.Logf, tsd.NewSystem())
		if err != nil || g.BeforeRoutes != want {
			t.Errorf("%q: %+v, %v; want %v", value, g, err, want)
		}
	}
}
