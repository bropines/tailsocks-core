// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package main

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/net/controladdr"
	"tailscale.com/net/tsdial"
)

// Only the service's own word that its block is on counts.
func TestServiceBlocks(t *testing.T) {
	dir, err := os.MkdirTemp("", "ca") // a socket's path must be short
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
			c.Write([]byte(<-answers))
			c.Close()
		}
	}()

	const on = `{"version":1,"status":{"state":"failed","block":"on"}}` + "\n"
	for _, tt := range []struct {
		answer string
		want   bool
		err    string
	}{
		{on, true, ""},
		{`{"version":1,"status":{"block":"off"}}` + "\n", false, ""},
		{`{"version":1,"status":{"block":"unknown"}}` + "\n", false, ""},
		{`{"version":1,"status":{"block":"on"},"error":{"message":"why"}}` + "\n", false, "why"},
		{`{"version":2,"status":{"block":"on"}}` + "\n", false, "no status"},
		{`{"version":1}` + "\n", false, "no status"},
		{"what\n", false, "cannot be read"},
		{"", false, "no answer"},
	} {
		answers <- tt.answer
		got, err := serviceBlocks(socket)
		if request := <-requests; request != `{"version":1,"method":"status"}`+"\n" {
			t.Errorf("asked with %q", request)
		}
		if got != tt.want || (err == nil) != (tt.err == "") || err != nil && !strings.Contains(err.Error(), tt.err) {
			t.Errorf("%q: %v, %v", tt.answer, got, err)
		}
	}

	// Without an exit node there is no block, and the service is not asked.
	g := &tsdial.ExitGuard{}
	enableControlAddress(g, t.Logf, socket)
	defer controladdr.Enable(func() bool { return false })
	g.SetPrefs(false, false)
	if controladdr.Blocked() || len(requests) != 0 {
		t.Error("without an exit node")
	}
	g.SetPrefs(true, false)
	answers <- on
	if !controladdr.Blocked() {
		t.Error("with an exit node and the block")
	}
	<-requests
	ln.Close()
	if controladdr.Blocked() {
		t.Error("a service that does not run has said that it blocks")
	}
}
