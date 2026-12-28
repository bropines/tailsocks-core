// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"strings"
	"testing"

	"tailscale.com/tsd"
)

// A list with a mistake stops the start and names it: part of it must not be
// used, and neither must the kill switch be left out.
func TestExitGuardAllowList(t *testing.T) {
	t.Setenv("TS_EXIT_GUARD", "1")
	for list, want := range map[string]string{
		"":                                "",
		"192.0.2.0/24, 2001:db8::/32":     "",
		"192.0.2.0/24,nonsense":           `"nonsense"`,
		"192.0.2.0/24,0.0.0.0/0":          "protect nothing",
		"::/1,8000::/1":                   "protect nothing",
		"192.0.2.0/24,192.0.2.1/24,::1/0": "192.0.2.0/24",
	} {
		t.Setenv("TS_EXIT_GUARD_ALLOW", list)
		g, err := newExitGuard(t.Logf, tsd.NewSystem())
		if want == "" {
			if err != nil || g == nil || (len(g.Allow) == 2) != (list != "") {
				t.Errorf("%q: %+v, %v", list, g, err)
			}
			continue
		}
		if err == nil || g != nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "TS_EXIT_GUARD_ALLOW") {
			t.Errorf("%q: %v, %v; want an error with %s", list, g, err, want)
		}
	}
}
