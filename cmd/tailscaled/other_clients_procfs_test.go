// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || darwin

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeProcess struct {
	comm, uid, caps, net, user, args string
}

// fakeProc makes a /proc with PID 1 and these processes.
func fakeProc(t *testing.T, list map[int]fakeProcess) string {
	t.Helper()
	proc := t.TempDir()
	// Linux makes no link to nothing, macOS does.
	list[1] = fakeProcess{comm: "systemd", uid: "0\t0\t0\t0", caps: "0", net: "net:[1]", user: "user:[1]"}
	for pid, p := range list {
		dir := filepath.Join(proc, fmt.Sprint(pid))
		ok(t, os.MkdirAll(filepath.Join(dir, "ns"), 0o700))
		write := func(name, text string) { ok(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600)) }
		write("comm", p.comm+"\n")
		write("status", fmt.Sprintf("Name:\t%s\nState:\tS (sleeping)\nUid:\t%s\nCapEff:\t%s\n", p.comm, p.uid, p.caps))
		write("cmdline", strings.ReplaceAll(p.args, " ", "\x00")+"\x00")
		ok(t, os.Symlink(p.net, filepath.Join(dir, "ns", "net")))
		ok(t, os.Symlink(p.user, filepath.Join(dir, "ns", "user")))
	}
	ok(t, os.MkdirAll(filepath.Join(proc, "self", "ns"), 0o700))
	ok(t, os.Symlink("net:[1]", filepath.Join(proc, "self", "ns", "net")))
	ok(t, os.Symlink("user:[1]", filepath.Join(proc, "self", "ns", "user")))
	ok(t, os.WriteFile(filepath.Join(proc, "uptime"), nil, 0o600))
	return proc
}

func TestDaemons(t *testing.T) {
	const (
		rootUID = "0\t0\t0\t0"
		userUID = "1000\t1000\t1000\t1000"
		none    = "0000000000000000"
		all     = "000001ffffffffff"
		admin   = "0000000000001000" // only CAP_NET_ADMIN
		most    = "000001ffffffefff" // all but CAP_NET_ADMIN
	)
	official := fakeProcess{"tailscaled", rootUID, all, "net:[1]", "user:[1]", "/usr/sbin/tailscaled --port=41641"}
	for name, c := range map[string]struct {
		change func(p *fakeProcess)
		want   bool
	}{
		"official":                {func(p *fakeProcess) {}, true},
		"NixOS":                   {func(p *fakeProcess) { p.comm = ".tailscaled-wra" }, true},
		"another program":         {func(p *fakeProcess) { p.comm = "netbird" }, false},
		"a user's program":        {func(p *fakeProcess) { p.uid, p.caps = userUID, none }, false},
		"other rights":            {func(p *fakeProcess) { p.uid, p.caps = userUID, most }, false},
		"the right, not root":     {func(p *fakeProcess) { p.uid, p.caps = userUID, admin }, true},
		"the right, unshare -r":   {func(p *fakeProcess) { p.uid, p.caps, p.user = userUID, all, "user:[2]" }, false},
		"dropped effective UID":   {func(p *fakeProcess) { p.uid, p.caps = "0\t1000\t0\t1000", none }, true},
		"container":               {func(p *fakeProcess) { p.net = "net:[2]" }, false},
		"container, host network": {func(p *fakeProcess) { p.user = "user:[2]" }, true},
		"userspace as root":       {func(p *fakeProcess) { p.args = "tailscaled --tun=userspace-networking" }, false},
		"userspace, two words":    {func(p *fakeProcess) { p.args = "tailscaled -tun userspace-networking" }, false},
		"userspace as fallback":   {func(p *fakeProcess) { p.args = "tailscaled --tun=tailscale0,userspace-networking" }, true},
		"the last one counts":     {func(p *fakeProcess) { p.args = "tailscaled --tun=userspace-networking --tun=tun5" }, true},
		"not a flag":              {func(p *fakeProcess) { p.args = "tailscaled tun=userspace-networking" }, true},
		"SSH session":             {func(p *fakeProcess) { p.args = "/usr/sbin/tailscaled be-child ssh" }, false},
		"no arguments":            {func(p *fakeProcess) { p.args = "" }, true},
	} {
		t.Run(name, func(t *testing.T) {
			p := official
			c.change(&p)
			got, err := daemons(fakeProc(t, map[int]fakeProcess{70: p}), 0)
			if err != nil || (len(got) == 1) != c.want || c.want && got[0] != p.comm+" (PID 70)" {
				t.Errorf("found %q, %v; want %v", got, err, c.want)
			}
		})
	}

	proc := fakeProc(t, map[int]fakeProcess{70: official, 71: official})
	if got, err := daemons(proc, 70); err != nil || len(got) != 1 || got[0] != "tailscaled (PID 71)" {
		t.Errorf("without our own: %q, %v", got, err)
	}
	zombie := "State:\tZ (zombie)\nUid:\t0\t0\t0\t0\nCapEff:\t0\n"
	ok(t, os.WriteFile(filepath.Join(proc, "71", "status"), []byte(zombie), 0o600))
	if got, err := daemons(proc, 70); err != nil || len(got) != 0 {
		t.Errorf("a zombie: %q, %v", got, err)
	}
}

// What cannot be read must never count as "there is none".
func TestDaemonsUnknown(t *testing.T) {
	official := fakeProcess{"tailscaled", "0\t0\t0\t0", "3fff", "net:[1]", "user:[1]", "tailscaled"}
	for name, damage := range map[string]func(proc string) error{
		"no list":    func(proc string) error { return os.RemoveAll(proc) },
		"hidepid":    func(proc string) error { return os.RemoveAll(filepath.Join(proc, "1")) },
		"status":     func(proc string) error { return os.WriteFile(filepath.Join(proc, "70", "status"), nil, 0o600) },
		"our own ns": func(proc string) error { return os.RemoveAll(filepath.Join(proc, "self")) },
		"its ns": func(proc string) error {
			ns := filepath.Join(proc, "70", "ns", "net")
			if err := os.Remove(ns); err != nil {
				return err
			}
			return os.WriteFile(ns, nil, 0o600) // it is not a link: another error than "missing"
		},
	} {
		t.Run(name, func(t *testing.T) {
			proc := fakeProc(t, map[int]fakeProcess{70: official})
			ok(t, damage(proc))
			if got, err := daemons(proc, 0); err == nil {
				t.Errorf("found %q without an error", got)
			}
		})
	}
	proc := fakeProc(t, map[int]fakeProcess{70: official})
	ok(t, os.Remove(filepath.Join(proc, "70", "status")))
	if got, err := daemons(proc, 0); err != nil || len(got) != 0 {
		t.Errorf("a process that has just ended: %q, %v", got, err)
	}
}
