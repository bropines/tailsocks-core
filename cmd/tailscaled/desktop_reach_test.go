// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/health"
	"tailscale.com/ipn/localapi"
	"tailscale.com/types/ipproto"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/wgengine/netstack"
)

func TestDesktopReach(t *testing.T) {
	ht := health.NewTracker(eventbustest.NewBus(t))
	ht.SetIPNState("Running", true)
	file := filepath.Join(t.TempDir(), "policy")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const good = "mode default\nclose tcp 41001\n"
	write(good)
	a := newDesktopReach(t.Logf, file, &udpRelays{prefix: filepath.Join(t.TempDir(), "one.")}, ht)
	asks(t, a, ipproto.TCP, 41001, false)
	asks(t, a, ipproto.UDP, 41001, true)
	asks(t, a, ipproto.TCP, 5555, true)
	asks(t, a, ipproto.TCP, remoteManagementPort, true) // like any other port
	if ht.IsUnhealthy(reachWarnable) {
		t.Error("there is a warning about a good file")
	}

	// Neither the new nor the old ports of other accounts can be trusted.
	for what, breakIt := range map[string]func(){
		"empty":         func() { write("") },
		"no mode":       func() { write("close tcp 41001\n") },
		"a broken line": func() { write("mode default\nclose tcp 4100x\n") },
		"no file": func() {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		},
	} {
		breakIt()
		a.expire()
		for _, port := range []uint16{41001, 41002, 5555, remoteManagementPort} {
			asks(t, a, ipproto.TCP, port, false)
			asks(t, a, ipproto.UDP, port, false)
		}
		if p := a.policy.Load(); p.failsafe == "" || !strings.Contains(p.String(), "every local port is closed") {
			t.Errorf("%s: %v", what, p)
		}
		waitReachWarning(t, what, ht, true)
		write(good)
		waitReachWarning(t, what+", repaired", ht, false) // by itself, nobody asks
		asks(t, a, ipproto.TCP, 41001, false)
		asks(t, a, ipproto.TCP, 5555, true)
	}
}

// Without a path nothing is open, whatever lies beside the socket.
func TestDesktopReachWithoutAPath(t *testing.T) {
	ht := health.NewTracker(eventbustest.NewBus(t))
	ht.SetIPNState("Running", true)
	a := newDesktopReach(t.Logf, "", &udpRelays{prefix: filepath.Join(t.TempDir(), "one.")}, ht)
	asks(t, a, ipproto.TCP, 5555, false)
	waitReachWarning(t, "no path", ht, true)
}

// A policy is trusted for a second from when its read began, and one read does
// not replace what a later one has found. The layer relies on both. What the
// system's clock says does not matter: see TestClosingWithTheClockSetBack.
func TestDesktopReachAge(t *testing.T) {
	ht := health.NewTracker(eventbustest.NewBus(t))
	ht.SetIPNState("Running", true)
	file := filepath.Join(t.TempDir(), "policy")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("mode default\n")
	a := newDesktopReach(t.Logf, file, &udpRelays{prefix: filepath.Join(t.TempDir(), "one.")}, ht)
	asks(t, a, ipproto.TCP, 41001, true)
	write("mode default\nclose tcp 41001\n")
	asks(t, a, ipproto.TCP, 41001, true) // the control: it is still trusted

	time.Sleep(tailnetReachTTL + 100*time.Millisecond)
	asks(t, a, ipproto.TCP, 41001, false)

	// As if this read had taken almost the whole second.
	write("mode default\nclose tcp 41002\n")
	a.readAt.Store(freshNow() - int64(tailnetReachTTL))
	asks(t, a, ipproto.TCP, 41002, false)

	// Whoever asks during a read waits for what it finds.
	write("mode default\nclose tcp 41003\n")
	a.expire()
	a.reading.Lock()
	answer := make(chan bool)
	go func() { answer <- a.allow(ipproto.TCP, 41004) }()
	select {
	case got := <-answer:
		a.reading.Unlock()
		t.Errorf("answered %v without waiting for the read", got)
	case <-time.After(100 * time.Millisecond):
		write("mode default\nclose tcp 41004\n")
		a.reading.Unlock()
		if <-answer {
			t.Error("an older policy replaced the new one")
		}
	}
}

// Only what the policy closes by name is taken from flows that already exist.
func TestDesktopReachCloses(t *testing.T) {
	ht := health.NewTracker(eventbustest.NewBus(t))
	ht.SetIPNState("Running", true)
	file := filepath.Join(t.TempDir(), "policy")
	if err := os.WriteFile(file, []byte("mode default\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newDesktopReach(func(string, ...any) {}, file, &udpRelays{prefix: filepath.Join(t.TempDir(), "one.")}, ht)
	for policy, want := range map[string]bool{
		"mode default\nclose tcp 41001\n": true,
		"mode strict\nclose tcp 41001\n":  true,
		"mode default\nclose udp 41001\n": false,
		"mode default\nclose tcp 41002\n": false,
		"mode strict\n":                   false, // a new flow is refused
		"damaged\n":                       false, // and here
	} {
		if err := os.WriteFile(file, []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
		a.expire()
		if got := a.closes()(ipproto.TCP, 41001); got != want {
			t.Errorf("%q: closes it by name: %v, want %v", policy, got, want)
		}
	}
}

// The proxies get everything that they ask about peers, also without a policy.
func TestGuardLoopbackTellsTheProxies(t *testing.T) {
	ht := health.NewTracker(eventbustest.NewBus(t))
	ht.SetIPNState("Running", true)
	t.Setenv("TS_TAILNET_REACH_FILE", "")
	clear := func() {
		proxyTailnetReach.Store(nil)
		proxyPeerBehind.Store(nil)
		proxyOwnAddr.Store(nil)
		proxyUDPOpen.Store(nil)
	}
	clear()
	t.Cleanup(clear)
	guardLoopback(func(string, ...any) {}, new(netstack.Impl), ht)
	reach, udpOpen := proxyTailnetReach.Load(), proxyUDPOpen.Load()
	if reach == nil || udpOpen == nil || proxyPeerBehind.Load() == nil || proxyOwnAddr.Load() == nil {
		t.Fatal("something is missing, so the proxies would take peers for local apps")
	}
	if (*reach)(1080) || (*udpOpen)() {
		t.Error("something is open without a policy")
	}
}

// A switch for remote management beside the socket does nothing on a computer,
// with a TUN and without. On Windows the socket is a pipe, and any local user
// could make "its" switch. No pipe is needed here: nothing may look for one.
func TestNoRemoteManagement(t *testing.T) {
	oldPath, oldForward := args.socketpath, remoteForward.Swap(nil)
	t.Cleanup(func() {
		args.socketpath = oldPath
		remoteForward.Store(oldForward)
	})
	socket, flip := remoteSwitchFor(t)
	flip(true)
	for _, path := range []string{socket, `\\.\pipe\tailsocks-test`} {
		for _, onlyNetstack := range []bool{false, true} { // false is TUN mode
			remoteForward.Store(nil)
			args.socketpath = path
			ns := &netstack.Impl{ProcessLocalIPs: onlyNetstack}
			forwardRemoteManagement(t.Logf, ns)
			if ns.ProcessLocalTCPPort != nil || remoteForward.Load() != nil {
				t.Errorf("%s, only netstack %v: remote management can be switched on", path, onlyNetstack)
				continue
			}
			rec := httptest.NewRecorder()
			serveRemoteManagementPort(&localapi.Handler{PermitRead: true}, rec,
				httptest.NewRequest("GET", "/localapi/v0/remote-management-port", nil))
			var answer struct{ Forwarded bool }
			if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || rec.Code != 200 || answer.Forwarded {
				t.Errorf("%s, only netstack %v: the LocalAPI says %d %s", path, onlyNetstack, rec.Code, rec.Body)
			}
		}
	}
}

func waitReachWarning(t *testing.T, what string, ht *health.Tracker, want bool) {
	t.Helper()
	for end := time.Now().Add(3 * reachPoll); ht.IsUnhealthy(reachWarnable) != want; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: the warning is %v, want %v", what, !want, want)
		}
	}
}
