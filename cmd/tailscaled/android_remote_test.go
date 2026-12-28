// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/ipn/localapi"
)

// remoteSwitchFor lays out an app's files/ directory in a temporary place and
// returns the daemon's socket path in it and a func that flips the switch.
func remoteSwitchFor(t *testing.T) (socket string, flip func(on bool)) {
	t.Helper()
	files := t.TempDir()
	file := filepath.Join(files, remoteSwitchDir, remoteSwitchName)
	return filepath.Join(files, "tailscaled.sock"), func(on bool) {
		t.Helper()
		if !on {
			if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			return
		}
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// expire makes the datapath's next question a fresh look at the switch, as
// remoteSwitchTTL passing would.
func (f *remoteForwarder) expire() { f.readAt.Store(0) }

func TestRemoteForwarderFollowsTheSwitch(t *testing.T) {
	socket, flip := remoteSwitchFor(t)
	f := newRemoteForwarder(t.Logf, socket, false)

	if f.keeps(remoteManagementPort) {
		t.Error("the port is kept though the switch was never on")
	}
	if f.forwarded() {
		t.Error("forwarded though the switch was never on")
	}

	flip(true)
	// The datapath does not look again within remoteSwitchTTL...
	if f.keeps(remoteManagementPort) {
		t.Error("the datapath looked at the switch again before its time")
	}
	// ...but whoever asks the LocalAPI gets the truth, and the datapath has it
	// from that moment.
	if !f.forwarded() {
		t.Error("not forwarded with the switch on")
	}
	if !f.keeps(remoteManagementPort) {
		t.Error("the port is not kept with the switch on")
	}
	for _, port := range []uint16{0, 22, 80, 1055, remoteManagementPort - 1, remoteManagementPort + 1, 65535} {
		if f.keeps(port) {
			t.Errorf("port %d is kept; only %d may be", port, remoteManagementPort)
		}
	}

	flip(false)
	f.expire()
	if f.keeps(remoteManagementPort) {
		t.Error("the port is still kept after the switch went off")
	}
	if f.forwarded() {
		t.Error("still forwarded after the switch went off")
	}

	// The datapath finds the switch on its own once its last look is old.
	flip(true)
	f.expire()
	if !f.keeps(remoteManagementPort) {
		t.Error("the datapath did not find the switch on")
	}
}

// Only a regular file is the switch: the app tests it with File.isFile.
func TestRemoteForwarderWantsAFile(t *testing.T) {
	socket, _ := remoteSwitchFor(t)
	f := newRemoteForwarder(t.Logf, socket, false)
	if err := os.MkdirAll(f.switchFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if f.forwarded() || f.keeps(remoteManagementPort) {
		t.Error("a directory was taken for the switch")
	}
}

// In userspace-networking netstack has every port of the node's addresses, and
// the loopback guard lets the port through to localhost only while the switch
// is on: forwarded is the switch there too.
func TestRemoteForwarderEveryPort(t *testing.T) {
	socket, flip := remoteSwitchFor(t)
	f := newRemoteForwarder(t.Logf, socket, true)
	if f.forwarded() {
		t.Error("forwarded with the switch off")
	}
	if f.keeps(remoteManagementPort) {
		t.Error("the port is kept by the switch though the switch is off")
	}
	flip(true)
	if !f.forwarded() {
		t.Error("not forwarded with the switch on")
	}
}

func TestRemoteForwarderNeedsASocketPath(t *testing.T) {
	if f := newRemoteForwarder(t.Logf, "", false); f != nil {
		t.Errorf("a forwarder with no socket path: %+v", f)
	}
}

func TestServeRemoteManagementPort(t *testing.T) {
	ask := func(h *localapi.Handler) (int, string) {
		rec := httptest.NewRecorder()
		serveRemoteManagementPort(h, rec, httptest.NewRequest("GET", "/localapi/v0/remote-management-port", nil))
		return rec.Code, rec.Body.String()
	}
	type answer struct {
		Port      int
		Forwarded bool
	}
	want := func(t *testing.T, body string, forwarded bool) {
		t.Helper()
		var a answer
		if err := json.Unmarshal([]byte(body), &a); err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if a.Port != remoteManagementPort || a.Forwarded != forwarded {
			t.Errorf("answer %+v, want port %d forwarded %v", a, remoteManagementPort, forwarded)
		}
	}
	old := remoteForward.Load()
	t.Cleanup(func() { remoteForward.Store(old) })

	if code, _ := ask(&localapi.Handler{}); code != http.StatusForbidden {
		t.Errorf("without read access: %d", code)
	}

	// No netstack: nothing is forwarded.
	remoteForward.Store(nil)
	code, body := ask(&localapi.Handler{PermitRead: true})
	if code != http.StatusOK {
		t.Fatalf("status %d: %s", code, body)
	}
	want(t, body, false)

	socket, flip := remoteSwitchFor(t)
	remoteForward.Store(newRemoteForwarder(t.Logf, socket, false))
	_, body = ask(&localapi.Handler{PermitRead: true})
	want(t, body, false)
	flip(true)
	_, body = ask(&localapi.Handler{PermitRead: true})
	want(t, body, true)
	flip(false)
	_, body = ask(&localapi.Handler{PermitRead: true})
	want(t, body, false)
}
