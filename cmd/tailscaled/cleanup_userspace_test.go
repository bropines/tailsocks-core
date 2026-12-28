// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"os"
	"strings"
	"testing"
)

func TestSkipStartCleanUp(t *testing.T) {
	for _, c := range []struct {
		goos, tun string
		asked     bool
		want      bool
	}{
		{"darwin", "userspace-networking", false, true},
		{"darwin", "userspace-networking", true, false}, // --cleanup was asked for
		{"darwin", "utun", false, false},
		{"darwin", "utun842", false, false},
		// A TUN with a fallback may still be a TUN.
		{"darwin", "utun,userspace-networking", false, false},
		{"linux", "userspace-networking", false, false},
		{"windows", "userspace-networking", false, false},
	} {
		if got := skipStartCleanUp(c.goos, c.tun, c.asked); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// The rule is worth nothing if run does not ask it right before the cleanup.
func TestStartCleanUpAsksTheRule(t *testing.T) {
	b, err := os.ReadFile("tailscaled.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	rule := strings.Index(src, "if !skipStartCleanUp(runtime.GOOS, args.tunname, args.cleanUp) {\n\t\tdns.CleanUp(")
	if rule < 0 {
		t.Fatal("run does not ask skipStartCleanUp right before dns.CleanUp")
	}
	if strings.Count(src, "dns.CleanUp(") != 1 || strings.Count(src, "router.CleanUp(") != 1 {
		t.Error("there is a cleanup that the rule does not cover")
	}
	if at := strings.Index(src, "router.CleanUp("); at < rule || at > rule+400 {
		t.Error("router.CleanUp is not inside the rule")
	}
}
