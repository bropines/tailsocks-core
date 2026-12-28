// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package exitblock

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The routes against a real kernel, in a network namespace of their own:
//
//	EXITBLOCK_REAL=1 unshare -rn go test -run Real ./net/exitblock/
func TestRealRoutes(t *testing.T) {
	if os.Getenv("EXITBLOCK_REAL") != "1" {
		t.Skip("set EXITBLOCK_REAL=1 in a network namespace of its own")
	}
	run := func(args ...string) (string, error) {
		out, err := exec.Command("ip", args...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	must := func(args ...string) {
		t.Helper()
		if out, err := run(args...); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	// wants says where a lookup of dst ends: an interface, or "" for
	// unreachable.
	wants := func(when, dst, dev string) {
		t.Helper()
		out, err := run("route", "get", dst)
		if dev == "" {
			// EHOSTUNREACH, the answer of an unreachable route; a lookup that
			// finds no route at all says ENETUNREACH.
			if err == nil || !strings.Contains(out, "No route to host") {
				t.Errorf("%s: %s: %q, %v; want unreachable", when, dst, out, err)
			}
		} else if !strings.Contains(out, "dev "+dev+" ") {
			t.Errorf("%s: %s: %q; want %s", when, dst, out, dev)
		}
	}
	set := func(on bool) {
		t.Helper()
		if v4, v6 := Set(on); v4 != nil || v6 != nil {
			t.Fatalf("Set(%v) = %v, %v", on, v4, v6)
		}
	}

	// The physical network, in the main table, and the rule into table 52.
	must("link", "add", "phys0", "type", "dummy")
	must("addr", "add", "192.0.2.10/24", "dev", "phys0")
	must("-6", "addr", "add", "2001:db8::10/64", "dev", "phys0", "nodad")
	must("link", "set", "phys0", "up")
	must("route", "add", "default", "via", "192.0.2.1")
	must("-6", "route", "add", "default", "via", "2001:db8::1")
	must("rule", "add", "fwmark", "0x0/0x2020000", "iif", "lo", "lookup", "52", "priority", "200")
	must("-6", "rule", "add", "fwmark", "0x0/0x2020000", "iif", "lo", "lookup", "52", "priority", "200")
	tunnel := func() {
		t.Helper()
		must("link", "add", "tailscale0", "type", "dummy")
		must("addr", "add", "100.64.0.1/32", "dev", "tailscale0")
		must("-6", "addr", "add", "fd7a:115c:a1e0::1/128", "dev", "tailscale0", "nodad")
		must("link", "set", "tailscale0", "up")
		must("route", "replace", "default", "dev", "tailscale0", "table", "52")
		must("-6", "route", "replace", "default", "dev", "tailscale0", "table", "52")
	}
	const v4, v6, lan = "203.0.113.5", "2001:db8:ffff::5", "198.51.100.7"
	must("route", "add", "throw", "198.51.100.0/24", "table", "52")

	set(false) // nothing there: not an error
	tunnel()
	must("link", "del", "tailscale0")
	wants("switch off, tunnel gone", v4, "phys0") // the leak
	wants("switch off, tunnel gone", v6, "phys0")

	tunnel()
	set(true)
	set(true)
	wants("tunnel up", v4, "tailscale0")
	wants("tunnel up", v6, "tailscale0")
	wants("tunnel up, a throw route", lan, "phys0")

	must("link", "del", "tailscale0")
	wants("tunnel gone", v4, "")
	wants("tunnel gone", v6, "")
	wants("tunnel gone, a throw route", lan, "phys0")
	if out, err := run("route", "get", v4, "mark", "0x2000000"); err != nil || !strings.Contains(out, "dev phys0 ") {
		t.Errorf("the daemon's own marked traffic: %q, %v; want phys0", out, err)
	}

	tunnel()
	wants("tunnel back", v4, "tailscale0")
	wants("tunnel back", v6, "tailscale0")
	must("route", "del", "default", "dev", "tailscale0", "table", "52")
	wants("the router removed its route", v4, "")

	// The exit node is cleared.
	set(false)
	set(false)
	wants("cleared", v4, "phys0")

	// The app's cleanup removes what a killed daemon left behind.
	set(true)
	must("route", "del", "unreachable", "default", "table", "52", "metric", "2000000000")
	must("-6", "route", "del", "unreachable", "default", "table", "52", "metric", "2000000000")
	must("link", "del", "tailscale0")
	wants("after the app's cleanup", v4, "phys0")
	wants("after the app's cleanup", v6, "phys0")
}
