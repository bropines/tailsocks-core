// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package main

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The service gets only the profile, and only its own clear answer counts.
func TestAskControlLookup(t *testing.T) {
	dir, err := os.MkdirTemp("", "cl") // a socket's path must be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	requests, answers := make(chan string, 1), make(chan string, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			requests <- line
			if a := <-answers; a == "wait" {
				c.Read(make([]byte, 1)) // until the client is gone
			} else {
				c.Write([]byte(a))
			}
			c.Close()
		}
	}()

	const url = "http://headscale.lan:8080"
	good := `{"version":1,"status":{"block":"on"},"lookup":{"url":"` + url + `","addresses":["192.168.1.7","fd00::7"]}}` + "\n"
	want := []netip.Addr{netip.MustParseAddr("192.168.1.7"), netip.MustParseAddr("fd00::7")}
	for _, tt := range []struct{ answer, err string }{
		{good, ""},
		{`{"version":1,"lookup":{"url":"` + url + `","addresses":["192.168.1.7"]},"error":{"message":"why"}}` + "\n", "why"},
		{`{"version":1,"status":{"block":"on"}}` + "\n", "did not say"},
		{`{"version":2,"lookup":{"url":"` + url + `","addresses":["192.168.1.7"]}}` + "\n", "did not say"},
		{`{"version":1,"lookup":{"url":"` + url + `","addresses":["x"]}}` + "\n", "cannot be read"},
		{"what\n", "cannot be read"},
		{"", "no answer"},
	} {
		answers <- tt.answer
		u, ips, err := askControlLookup(t.Context(), socket, "ab12")
		if request := <-requests; request != `{"version":1,"method":"control-lookup","profile":"ab12"}`+"\n" {
			t.Errorf("asked with %q", request)
		}
		if tt.err == "" && (err != nil || u != url || !slices.Equal(ips, want)) ||
			tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err) || len(ips) > 0) {
			t.Errorf("%q: %s, %v, %v", tt.answer, u, ips, err)
		}
	}

	// What the last status said about it. Everything that is not clear is off.
	for answer, want := range map[string][2]bool{
		`{"version":1,"status":{"block":"on","control_lookup":true}}`:                                       {true, true},
		`{"version":1,"status":{"block":"on","control_lookup":true,"lookup_after":"2000-01-01T00:00:00Z"}}`: {true, true},
		`{"version":1,"status":{"block":"on","control_lookup":true,"lookup_after":"soon"}}`:                 {true, false},
		`{"version":1,"status":{"block":"on","control_lookup":false}}`:                                      {},
		`{"version":1,"status":{"block":"on"}}`:                                                             {},
		`{"version":2,"status":{"block":"on","control_lookup":true}}`:                                       {},
		`what`: {},
	} {
		lastLookupStatus.Store(&lookupStatus{On: true})
		answers <- answer + "\n"
		serviceBlocks(socket)
		<-requests
		if on, ready := lastLookupStatus.Load().state(time.Now()); on != want[0] || ready != want[1] {
			t.Errorf("%s: %v, %v, want %v", answer, on, ready, want)
		}
	}
	lastLookupStatus.Store(nil)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for after, want := range map[time.Duration]bool{
		-time.Second: true, 0: true, time.Second: false, 10 * time.Minute: false,
		time.Hour: true, // the clock was set back
	} {
		s := &lookupStatus{true, now.Add(after).Format(time.RFC3339)}
		if on, ready := s.state(now); !on || ready != want {
			t.Errorf("%v later: %v, %v", after, on, ready)
		}
	}

	// It does not wait for the service once nobody needs the answer.
	ctx, cancel := context.WithCancel(t.Context())
	answers <- "wait"
	go func() {
		<-requests
		cancel()
	}()
	if _, _, err := askControlLookup(ctx, socket, "ab12"); err == nil {
		t.Error("no error")
	}
	ln.Close()
	if _, _, err := askControlLookup(t.Context(), socket, "ab12"); err == nil {
		t.Error("a service that does not run has answered")
	}
}
