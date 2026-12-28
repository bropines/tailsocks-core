// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || darwin

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestMacClients(t *testing.T) {
	official := macProcess{PID: 7, Root: true, Name: "tailscaled", Path: "/usr/local/bin/tailscaled", Args: []string{"tailscaled", "--port=41641"}}
	for name, c := range map[string]struct {
		change func(p *macProcess)
		want   bool
	}{
		"open source":            {func(p *macProcess) {}, true},
		"ours":                   {func(p *macProcess) { p.Path = "/Library/PrivilegedHelperTools/TailSocks/tailscaled" }, true},
		"the app from the site":  {func(p *macProcess) { p.Name, p.Args = "io.tailscale.ipn", nil }, true},
		"the App Store's app":    {func(p *macProcess) { p.Name, p.Args = "IPNExtension", nil }, true},
		"another program":        {func(p *macProcess) { p.Name = "netbird" }, false},
		"the app's window":       {func(p *macProcess) { p.Name, p.Root = "Tailscale", false }, false},
		"a user's program":       {func(p *macProcess) { p.Root = false }, false},
		"a user's fake":          {func(p *macProcess) { p.Name, p.Root = "IPNExtension", false }, false},
		"userspace as root":      {func(p *macProcess) { p.Args = []string{"tailscaled", "--tun=userspace-networking"} }, false},
		"userspace, two words":   {func(p *macProcess) { p.Args = []string{"tailscaled", "-tun", "userspace-networking"} }, false},
		"the last one counts":    {func(p *macProcess) { p.Args = []string{"tailscaled", "--tun=userspace-networking", "--tun=utun5"} }, true},
		"SSH session":            {func(p *macProcess) { p.Args = []string{"tailscaled", "be-child", "ssh"} }, false},
		"arguments not readable": {func(p *macProcess) { p.Path, p.Args = "", nil }, true},
	} {
		p := official
		c.change(&p)
		found := macClients([]macProcess{{PID: 1, Root: true, Name: "launchd"}, p}, 99)
		if (len(found) == 1) != c.want {
			t.Errorf("%s: found %q", name, found)
		}
		if len(found) == 1 && !strings.HasSuffix(found[0], " (PID 7)") {
			t.Errorf("%s: %q does not end with the process's number", name, found[0])
		}
		// Our own one is never another client.
		if found := macClients([]macProcess{p}, 7); len(found) != 0 {
			t.Errorf("%s: it found itself: %q", name, found)
		}
	}
	for _, name := range []string{"tailscaled", ".tailscaled-wra", "IPNExtension", "io.tailscale.ipn"} {
		if !macCandidate(name) {
			t.Errorf("macCandidate(%q) is false, so its arguments would not be read", name)
		}
	}
}

func TestParseProcArgs(t *testing.T) {
	raw := func(count byte, text string) []byte { return append([]byte{count, 0, 0, 0}, text...) }
	path, args, err := parseProcArgs(raw(3, "/Library/X/tailscaled\x00\x00\x00\x00tailscaled\x00--tun=utun842\x00--port=41642\x00HOME=/var/root\x00"))
	if err != nil || path != "/Library/X/tailscaled" || !slices.Equal(args, []string{"tailscaled", "--tun=utun842", "--port=41642"}) {
		t.Errorf("%q, %q, %v", path, args, err)
	}
	// No padding, and an empty argument.
	path, args, err = parseProcArgs(raw(2, "/p\x00a\x00\x00E=1\x00"))
	if err != nil || path != "/p" || !slices.Equal(args, []string{"a", ""}) {
		t.Errorf("%q, %q, %v", path, args, err)
	}
	for name, b := range map[string][]byte{
		"empty":         nil,
		"only a count":  raw(1, ""),
		"no path":       raw(1, "\x00a\x00"),
		"cut off":       raw(3, "/p\x00a\x00b"),
		"a wrong count": {0xff, 0xff, 0xff, 0x7f, '/', 'p', 0, 'a', 0},
		"negative":      {0xff, 0xff, 0xff, 0xff, '/', 'p', 0, 'a', 0},
	} {
		if path, args, err := parseProcArgs(b); err == nil {
			t.Errorf("%s: read as %q, %q", name, path, args)
		}
	}
}
