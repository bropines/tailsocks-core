// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package controladdr

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/types/key"
)

// enable turns it on for a test. The block is on while *on is true.
func enable(t *testing.T, on *bool) {
	t.Helper()
	old := blocked.Load()
	t.Cleanup(func() { blocked.Store(old) })
	Enable(func() bool { return *on })
}

func tcp(s string) net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"http://Headscale.lan:8080":          "http://headscale.lan:8080",
		"http://headscale.lan":               "http://headscale.lan:80",
		"HTTPS://h.example./":                "https://h.example:443",
		"https://h.example:8443":             "https://h.example:8443",
		"http://headscale":                   "http://headscale:80", // a Docker name
		"http://192.168.1.5:8080":            "",
		"http://[fd00::1]":                   "",
		"https://controlplane.tailscale.com": "",
		"https://login.tailscale.com":        "",
		"https://mytailscale.com":            "https://mytailscale.com:443",
		"ftp://h.example":                    "",
		"":                                   "",
	} {
		if got, _, _ := normalize(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestOffWithoutTheService(t *testing.T) {
	if s := New("http://headscale.lan:8080", t.Logf); s != nil {
		t.Fatal("it is on without Enable")
	}
	var s *Store // nothing may panic
	s.Load("x")
	s.Resolved("headscale.lan", nil)
	s.Connected(tcp("192.0.2.1:80"), key.NewMachine().Public())
	s.Forget()
	if _, ok := s.Candidate("headscale.lan"); ok || s.Ready() || s.CheckKey(key.MachinePublic{}) != nil || s.Save("/nowhere/x") != nil {
		t.Error("a nil Store does something")
	}
}

func TestRemember(t *testing.T) {
	on := true
	enable(t, &on)
	const url, host = "http://headscale.lan:8080", "headscale.lan"
	private, other := netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("192.168.1.6")
	serverKey, otherKey := key.NewMachine().Public(), key.NewMachine().Public()
	path := filepath.Join(t.TempDir(), FileName)

	s := New(url, t.Logf)
	none := func(when string) {
		t.Helper()
		if ip, ok := s.Candidate(host); ok {
			t.Errorf("%s: %v is used", when, ip)
		}
	}
	none("at first")
	s.Connected(tcp("192.168.1.5:8080"), serverKey)
	none("an address that no lookup found, such as a proxy's")
	s.Resolved("other.lan", []netip.Addr{private})
	s.Connected(tcp("192.168.1.5:8080"), serverKey)
	none("another name")
	s.Resolved(host, []netip.Addr{other, private})
	none("found, but not connected")
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("it was saved before it has worked")
	}

	s.Connected(tcp("[::ffff:192.168.1.5]:8080"), serverKey)
	on = false
	none("the block is off")
	if s.Ready() {
		t.Error("it is ready while the block is off")
	}
	on = true
	for _, name := range []string{"headscale.lan", "Headscale.LAN."} {
		if ip, ok := s.Candidate(name); !ok || ip != private || !s.Ready() {
			t.Errorf("%s: %v, %v", name, ip, ok)
		}
	}
	if _, ok := s.Candidate("derp.lan"); ok {
		t.Error("it is used for another name")
	}

	// With the candidate only the key that was proven there counts.
	if err := s.CheckKey(serverKey); err != nil {
		t.Errorf("the server's own key: %v", err)
	}
	if err := s.CheckKey(otherKey); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Errorf("another key: %v", err)
	}
	if err := s.CheckKey(key.MachinePublic{}); err == nil {
		t.Error("a server without a key was accepted")
	}
	// A connection that began with the candidate changes nothing.
	s.Connected(tcp("192.168.1.6:8080"), otherKey)
	if ip, ok := s.Candidate(host); !ok || ip != private {
		t.Errorf("after a connection to the candidate: %v, %v", ip, ok)
	}
	s.Resolved(host, []netip.Addr{other})
	if err := s.CheckKey(otherKey); err != nil {
		t.Errorf("after an ordinary lookup a new key is no error: %v", err)
	}

	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	// Windows has no such mode.
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("the file: %v, %v", fi, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("it is written again without a change")
	}
	s.Connected(tcp("192.168.1.6:8080"), otherKey) // the server has moved
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}

	// The next tailscaled, and other servers. One that was only loaded is
	// not written into another account's folder.
	for u, want := range map[string]bool{
		url: true, "http://headscale.lan": false, "https://headscale.lan:8080": false, "http://other.lan:8080": false,
	} {
		s := New(u, t.Logf)
		s.Load(path)
		ip, ok := s.Candidate(s.host)
		if ok != want || want && (ip != other || s.CheckKey(otherKey) != nil || s.CheckKey(serverKey) == nil) {
			t.Errorf("%s: %v, %v", u, ip, ok)
		}
		again := filepath.Join(t.TempDir(), FileName)
		if err := s.Save(again); err != nil {
			t.Error(err)
		}
		if _, err := os.Stat(again); err == nil {
			t.Errorf("%s: what was only read was written elsewhere", u)
		}
	}

	// A logout. A key that the candidate sends after it is refused too.
	if _, ok := s.Candidate(host); !ok {
		t.Fatal("no candidate")
	}
	s.Forget()
	none("after a logout")
	if s.CheckKey(otherKey) == nil || s.CheckKey(key.MachinePublic{}) == nil {
		t.Error("the candidate's key is accepted after a logout")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("it was saved again after a logout")
	}
}

func TestLoadDamaged(t *testing.T) {
	on := true
	enable(t, &on)
	good := `{"url":"http://headscale.lan:8080","address":"%","key":"` + key.NewMachine().Public().String() + `"}`
	for name, text := range map[string]string{
		"nothing": "", "text": "x", "no key": `{"url":"http://headscale.lan:8080","address":"192.168.1.5"}`,
		"no address":        strings.Replace(good, "%", "", 1),
		"any address":       strings.Replace(good, "%", "0.0.0.0", 1),
		"multicast address": strings.Replace(good, "%", "224.0.0.1", 1),
	} {
		path := filepath.Join(t.TempDir(), FileName)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		logged := false
		s := New("http://headscale.lan:8080", func(string, ...any) { logged = true })
		s.Load(path)
		if _, ok := s.Candidate("headscale.lan"); ok || !logged {
			t.Errorf("%s: used %v, logged %v", name, ok, logged)
		}
	}
}

// The same error, such as a full disk, is not told again and again.
func TestSaveFails(t *testing.T) {
	on := true
	enable(t, &on)
	s := New("http://headscale.lan", t.Logf)
	s.Resolved("headscale.lan", []netip.Addr{netip.MustParseAddr("192.168.1.5")})
	s.Connected(tcp("192.168.1.5:80"), key.NewMachine().Public())
	path := filepath.Join(t.TempDir(), "missing", FileName)
	if err := s.Save(path); err == nil {
		t.Fatal("no error")
	}
	if err := s.Save(path); err != nil {
		t.Errorf("the second time: %v", err)
	}
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(path); err != nil {
		t.Errorf("it was not tried again: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Error(err)
	}
}
