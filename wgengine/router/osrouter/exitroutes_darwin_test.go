// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package osrouter

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"tailscale.com/wgengine/router"
)

// fakeRT acts like macOS did in the S3 spike: route(8) always exits 0, adding
// over an existing route does nothing, and deleting an unscoped route ignores
// -iface and takes whatever is there.
type fakeRT struct {
	t       *testing.T
	entries []rtEntry
	log     []string
	noAdd   bool // "route add" silently does nothing
	noDel   string
}

var fakeIfs = map[int]string{4: "en0", 5: "en5", 11: "utun4", 21: "utun100"}

func ifIdx(name string) int {
	for i, n := range fakeIfs {
		if n == name {
			return i
		}
	}
	panic("unknown interface " + name)
}

func (k *fakeRT) ifName(i int) string       { return fakeIfs[i] }
func (k *fakeRT) table() ([]rtEntry, error) { return slices.Clone(k.entries), nil }

func (k *fakeRT) route(args ...string) (string, error) {
	line := strings.Join(args, " ")
	k.log = append(k.log, line)
	a := slices.DeleteFunc(slices.Clone(args), func(s string) bool { return s == "-q" || s == "-n" })
	op, fam := a[0], a[1]
	e := rtEntry{}
	rest := a[2:]
	if rest[0] == "-ifscope" {
		e.scoped, e.ifIndex = true, ifIdx(rest[1])
		rest = rest[2:]
	}
	switch {
	case rest[0] == "default" && fam == "-inet":
		e.dst = netip.MustParsePrefix("0.0.0.0/0")
	case rest[0] == "default":
		e.dst = netip.MustParsePrefix("::/0")
	default:
		e.dst = netip.MustParsePrefix(rest[0])
	}
	same := func(o rtEntry) bool {
		return o.dst == e.dst && o.scoped == e.scoped && (!e.scoped || o.ifIndex == e.ifIndex)
	}
	switch op {
	case "add":
		if rest[1] == "-iface" {
			e.ifIndex = ifIdx(rest[2])
		} else {
			e.gw = netip.MustParseAddr(rest[1]).WithZone("")
		}
		if slices.ContainsFunc(k.entries, same) {
			return "route: writing to routing socket: File exists", nil
		}
		if !k.noAdd {
			k.entries = append(k.entries, e)
		}
	case "delete":
		if k.noDel == "" || !strings.Contains(line, k.noDel) {
			k.entries = slices.DeleteFunc(k.entries, same)
		}
	default:
		k.t.Fatalf("unexpected command %q", line)
	}
	return "", nil
}

func ent(dst, ifName, gw string, scoped bool) rtEntry {
	e := rtEntry{dst: netip.MustParsePrefix(dst), ifIndex: ifIdx(ifName), scoped: scoped}
	if gw != "" {
		e.gw = netip.MustParseAddr(gw)
	}
	return e
}

func (k *fakeRT) String() string {
	var ss []string
	for _, e := range k.entries {
		s := e.dst.String() + " " + fakeIfs[e.ifIndex]
		if e.gw.IsValid() {
			s += " " + e.gw.String()
		}
		if e.scoped {
			s += " scoped"
		}
		ss = append(ss, s)
	}
	slices.Sort(ss)
	return strings.Join(ss, "\n")
}

func newFake(t *testing.T) (*fakeRT, *exitRoutes) {
	k := &fakeRT{t: t, entries: []rtEntry{
		ent("0.0.0.0/0", "en0", "192.168.64.1", false),
		ent("::/0", "en0", "fe80::1", false),
	}}
	x := &exitRoutes{logf: t.Logf, os: k, tunName: "utun4",
		marker: &routeMarker{path: filepath.Join(t.TempDir(), "marker")}}
	t.Cleanup(x.marker.close)
	return k, x
}

func (x *exitRoutes) sync() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.syncLocked()
}

func wantTable(t *testing.T, k *fakeRT, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got, w := k.String(), strings.Join(want, "\n"); got != w {
		t.Fatalf("table:\n%s\nwant:\n%s\ncommands:\n%s", got, w, strings.Join(k.log, "\n"))
	}
}

func wantProblem(t *testing.T, x *exitRoutes, sub string) {
	t.Helper()
	if (sub == "") != (x.problem == "") || !strings.Contains(x.problem, sub) {
		t.Fatalf("problem = %q, want %q", x.problem, sub)
	}
}

func marker(t *testing.T, x *exitRoutes) string {
	b, err := os.ReadFile(x.marker.path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

var (
	sys4   = "0.0.0.0/0 en0 192.168.64.1"
	sys6   = "::/0 en0 fe80::1"
	scoped = []string{sys4 + " scoped", sys6 + " scoped"}
	halves = []string{"0.0.0.0/1 utun4", "128.0.0.0/1 utun4", "::/1 utun4", "8000::/1 utun4"}
)

func all(lists ...[]string) []string { return slices.Concat(append(lists, []string{sys4, sys6})...) }

func TestExitRoutesOnOff(t *testing.T) {
	k, x := newFake(t)
	x.set(true, true)
	wantTable(t, k, all(scoped, halves)...)
	wantProblem(t, x, "")
	if !strings.Contains(k.log[0], "-ifscope") || !strings.Contains(strings.Join(k.log, "\n"), "default fe80::1%en0") {
		t.Errorf("want the scoped default first, and a zone on the IPv6 gateway:\n%s", strings.Join(k.log, "\n"))
	}
	n := len(k.log)
	x.sync()
	if len(k.log) != n {
		t.Errorf("a sync with nothing to fix ran %q", k.log[n:])
	}
	x.set(false, false)
	wantTable(t, k, sys4, sys6)
	if last := k.log[len(k.log)-1]; !strings.Contains(last, "delete -inet6 -ifscope") {
		t.Errorf("the scoped default must go last, got %q", last)
	}
	if m := marker(t, x); m != "" {
		t.Errorf("marker left behind: %q", m)
	}
}

func TestExitRoutesKeepForeignScopedDefault(t *testing.T) {
	k, x := newFake(t)
	k.entries = append(k.entries, ent("0.0.0.0/0", "en0", "192.168.64.1", true))
	x.set(true, false)
	x.set(false, false)
	wantTable(t, k, sys4, sys6, scoped[0])
}

func TestExitRoutesOtherVPN(t *testing.T) {
	k, x := newFake(t)
	k.entries = append(k.entries, ent("0.0.0.0/1", "utun100", "", false))
	x.set(true, false)
	wantProblem(t, x, "0.0.0.0/1 belongs to utun100")
	// The other VPN goes away: the next route event takes the route over.
	k.entries = slices.DeleteFunc(k.entries, func(e rtEntry) bool { return e.ifIndex == ifIdx("utun100") })
	x.sync()
	wantProblem(t, x, "")
	// It comes back on our second half, and turning off must not touch it.
	k.entries = slices.DeleteFunc(k.entries, func(e rtEntry) bool { return e.dst.String() == "128.0.0.0/1" })
	k.entries = append(k.entries, ent("128.0.0.0/1", "utun100", "", false))
	x.sync()
	wantProblem(t, x, "128.0.0.0/1 belongs to utun100")
	x.set(false, false)
	wantTable(t, k, sys4, sys6, "128.0.0.0/1 utun100")
	wantProblem(t, x, "")
}

func TestExitRoutesNetworkChanges(t *testing.T) {
	k, x := newFake(t)
	x.set(true, false)

	// Link down and up: the system's routes and ours on en0 vanish and only
	// the system's come back.
	k.entries = slices.DeleteFunc(k.entries, func(e rtEntry) bool { return e.ifIndex == ifIdx("en0") })
	x.sync()
	wantProblem(t, x, "")
	k.entries = append(k.entries, ent("0.0.0.0/0", "en0", "192.168.64.1", false))
	x.sync()
	wantTable(t, k, sys4, scoped[0], halves[0], halves[1])

	// New gateway on the same interface: ours is replaced.
	k.entries[slices.IndexFunc(k.entries, func(e rtEntry) bool { return e.gw.IsValid() && !e.scoped })].gw = netip.MustParseAddr("10.0.0.1")
	x.sync()
	wantTable(t, k, "0.0.0.0/0 en0 10.0.0.1", "0.0.0.0/0 en0 10.0.0.1 scoped", halves[0], halves[1])

	// New primary interface: the old scoped default is left to macOS.
	k.entries[slices.IndexFunc(k.entries, func(e rtEntry) bool { return e.gw.IsValid() && !e.scoped })] = ent("0.0.0.0/0", "en5", "172.16.0.1", false)
	x.sync()
	wantTable(t, k, "0.0.0.0/0 en5 172.16.0.1", "0.0.0.0/0 en5 172.16.0.1 scoped",
		"0.0.0.0/0 en0 10.0.0.1 scoped", halves[0], halves[1])
	if m := marker(t, x); m != "inet en5 172.16.0.1\n" {
		t.Errorf("marker = %q", m)
	}
	x.close()
	wantTable(t, k, "0.0.0.0/0 en5 172.16.0.1", "0.0.0.0/0 en0 10.0.0.1 scoped")
}

func TestExitRoutesSilentFailures(t *testing.T) {
	k, x := newFake(t)
	k.noAdd = true
	x.set(true, false)
	wantProblem(t, x, "could not add a default route for en0")
	wantProblem(t, x, "could not add route 0.0.0.0/1")
	if m := marker(t, x); m != "" {
		t.Errorf("marker = %q after a failed add", m)
	}
	k.noAdd = false
	x.sync()
	wantProblem(t, x, "")

	// If a /1 route cannot be removed, keep tailscaled's own way out.
	k.noDel = "128.0.0.0/1"
	x.set(false, false)
	wantProblem(t, x, "could not remove route 128.0.0.0/1")
	wantTable(t, k, sys4, sys6, scoped[0], halves[1])
	k.noDel = ""
	x.sync()
	wantProblem(t, x, "")
	wantTable(t, k, sys4, sys6)
}

func TestExitRoutesCrashCleanup(t *testing.T) {
	k, x := newFake(t)
	x.set(true, true)
	cleanUpExitRoutes(t.Logf, k, x.marker.path) // still running, so hands off
	wantTable(t, k, all(scoped, halves)...)

	// A crash: the lock goes away, and the /1 routes disappear with the utun.
	x.marker.close()
	k.entries = slices.DeleteFunc(k.entries, func(e rtEntry) bool { return e.ifIndex == ifIdx("utun4") })
	// Meanwhile IPv6 moved to another gateway, so that route is not ours.
	for i, e := range k.entries {
		if e.scoped && e.dst.Addr().Is6() {
			k.entries[i].gw = netip.MustParseAddr("fe80::2")
		}
	}
	cleanUpExitRoutes(t.Logf, k, x.marker.path)
	wantTable(t, k, sys4, sys6, "::/0 en0 fe80::2 scoped")
	if m := marker(t, x); m != "" {
		t.Errorf("marker = %q", m)
	}
	cleanUpExitRoutes(t.Logf, k, filepath.Join(t.TempDir(), "missing"))
}

func TestBSDRouterD3(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "log")
	for _, name := range []string{"route", "ifconfig"} {
		script := fmt.Sprintf("#!/bin/sh\necho %s \"$@\" >> '%s'\n", name, logFile)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	home, subnet := netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.1.0.0/16")
	var exits [][2]bool
	closed := false
	r := &userspaceBSDRouter{logf: t.Logf, tunname: "utun4",
		setExitRoutes:   func(a, b bool) { exits = append(exits, [2]bool{a, b}) },
		ownsRoute:       func(p netip.Prefix) (bool, error) { return p == subnet, nil },
		closeExitRoutes: func() { closed = true },
	}
	cfg := &router.Config{
		LocalAddrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		Routes:     []netip.Prefix{home, subnet, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
	}
	for _, c := range []*router.Config{cfg, nil} {
		if err := r.Set(c); err != nil {
			t.Fatal(err)
		}
	}
	r.Close()
	b, _ := os.ReadFile(logFile)
	got := string(b)
	if strings.Contains(got, "/0 ") {
		t.Errorf("a default route was added or deleted directly:\n%s", got)
	}
	if strings.Contains(got, "delete -inet 192.168.1.0/24") || !strings.Contains(got, "delete -inet 10.1.0.0/16") {
		t.Errorf("only routes on our tunnel may be deleted:\n%s", got)
	}
	if want := [][2]bool{{true, true}, {false, false}}; !slices.Equal(exits, want) || !closed {
		t.Errorf("exit routes = %v, closed = %v", exits, closed)
	}
}

// TestDarwinTable compares the parser with netstat on the real table. It only
// reads, and needs no root.
func TestDarwinTable(t *testing.T) {
	table, err := darwinRT{}.table()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		t.Skip(err)
	}
	checked := 0
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "default" || !strings.Contains(f[2], "G") {
			continue
		}
		gw, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		checked++
		if _, ok := findRoute(table, func(e rtEntry) bool {
			return e.dst == families[0].all && e.gw == gw && e.scoped == strings.Contains(f[2], "I") &&
				darwinRT{}.ifName(e.ifIndex) == f[3]
		}); !ok {
			t.Errorf("not in the parsed table: %q", line)
		}
	}
	for _, e := range table {
		if e.gw.IsValid() && e.dst.Bits() == 0 || e.dst.Bits() == 1 {
			t.Logf("parsed: %v %s gw=%v scoped=%v", e.dst, darwinRT{}.ifName(e.ifIndex), e.gw, e.scoped)
		}
	}
	t.Logf("checked %d IPv4 defaults, %d routes in all", checked, len(table))
}

// TestMonitorCloses checks that the routing socket opens without root and that
// close does not hang on it.
func TestMonitorCloses(t *testing.T) {
	_, x := newFake(t)
	x.watch = true
	x.set(true, false)
	if x.monitor == nil {
		t.Fatal("no monitor")
	}
	time.Sleep(50 * time.Millisecond)
	done := make(chan struct{})
	go func() { x.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("close hangs")
	}
}
