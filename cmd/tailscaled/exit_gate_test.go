// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// gateService is the TUN service as the gate sees it.
type gateService struct {
	mu     sync.Mutex
	heard  []string
	err    error
	failed string
	slept  int
}

func (s *gateService) gate() *exitGate {
	return &exitGate{
		logf: func(string, ...any) {},
		tell: func(selected, lan bool) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.heard = append(s.heard, fmt.Sprintf("%v/%v", selected, lan))
			return s.err
		},
		fatal: func(format string, a ...any) {
			s.failed = fmt.Sprintf(format, a...) // the lock is held by tell's caller, not by tell
		},
		sleep: func(time.Duration) {
			s.mu.Lock()
			s.slept++
			s.mu.Unlock()
			time.Sleep(time.Millisecond)
		},
	}
}

func (s *gateService) took() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	heard := strings.Join(s.heard, " ")
	s.heard = nil
	return heard
}

func TestExitGate(t *testing.T) {
	s := &gateService{}
	g := s.gate()
	want := func(what, heard string) {
		t.Helper()
		if got := s.took(); got != heard {
			t.Errorf("%s: the service heard %q, want %q", what, got, heard)
		}
		if s.failed != "" {
			t.Fatalf("%s: tailscaled would have ended: %s", what, s.failed)
		}
	}
	g.set(false, true) // the local network means nothing without an exit node
	want("start without an exit node", "false/false")
	g.set(false, false)
	want("nothing new", "")
	g.set(true, false)
	g.set(true, false)
	want("an exit node", "true/false")
	g.set(true, true)
	want("the local network opens", "true/true")
	g.set(true, false)
	want("the local network closes", "true/false")
	g.set(false, false)
	want("no exit node", "false/false")
}

// Without the service's answer an exit node must not be used.
func TestExitGateEndsTailscaled(t *testing.T) {
	s := &gateService{err: errors.New("no firewall")}
	g := s.gate()
	g.set(true, false)
	if !strings.Contains(s.failed, "no firewall") || !strings.Contains(s.failed, "tailscaled ends") {
		t.Errorf("tailscaled goes on with the exit node: %q", s.failed)
	}
	if heard := s.took(); heard != strings.TrimSpace(strings.Repeat("true/false ", exitGateTries)) {
		t.Errorf("attempts: %q", heard)
	}
	// One failed answer is not the end: the service may just be starting.
	s = &gateService{err: errors.New("not yet")}
	g = s.gate()
	inner := g.tell
	g.tell = func(selected, lan bool) error {
		err := inner(selected, lan)
		s.mu.Lock()
		s.err = nil
		s.mu.Unlock()
		return err
	}
	g.set(true, true)
	if s.failed != "" || s.took() != "true/true true/true" {
		t.Errorf("it gave up after one attempt: %q", s.failed)
	}
}

// "No exit node" only opens the block, so it may arrive late, but it must
// arrive, and never after an exit node was selected again.
func TestExitGateTellsLater(t *testing.T) {
	s := &gateService{err: errors.New("the service restarts")}
	g := s.gate()
	g.set(false, false)
	if s.failed != "" {
		t.Fatalf("tailscaled would have ended: %s", s.failed)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.mu.Lock()
		n := len(s.heard)
		s.mu.Unlock()
		if n >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("it did not try again")
		}
		time.Sleep(time.Millisecond)
	}
	s.mu.Lock()
	s.err = nil
	s.mu.Unlock()
	for !func() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.told }() {
		if time.Now().After(deadline) {
			t.Fatal("it was never told")
		}
		time.Sleep(time.Millisecond)
	}
	s.took()
	time.Sleep(20 * time.Millisecond)
	if heard := s.took(); heard != "" {
		t.Errorf("it goes on telling: %q", heard)
	}

	// An exit node is selected while "none" is still owed.
	g.set(true, false)
	s.mu.Lock()
	s.err = errors.New("the service restarts")
	s.mu.Unlock()
	g.set(false, false)
	s.mu.Lock()
	s.err = nil
	s.mu.Unlock()
	g.set(true, false)
	if s.failed != "" {
		t.Fatalf("tailscaled would have ended: %s", s.failed)
	}
	s.took()
	time.Sleep(20 * time.Millisecond)
	if heard := s.took(); heard != "" {
		t.Errorf("an old \"none\" after an exit node was selected: %q", heard)
	}
}

// The real socket and the service's lines.
func TestTellExitGate(t *testing.T) {
	dir, err := os.MkdirTemp("", "gate") // a socket's path must be short
	ok(t, err)
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", socket)
	ok(t, err)
	defer ln.Close()
	answers := make(chan string, 1)
	requests := make(chan string, 1)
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
	for _, c := range []struct {
		selected, lan   bool
		request, answer string
		err             string
	}{
		{true, true, `{"version":1,"method":"exit-node","selected":true,"lan":true}`, `{"version":1,"status":{"block":"on"}}` + "\n", ""},
		{false, false, `{"version":1,"method":"exit-node","selected":false}`, `{"version":1}` + "\n", ""},
		{true, false, `{"version":1,"method":"exit-node","selected":true}`, `{"version":1,"error":{"code":"failed","message":"no firewall"}}` + "\n", "no firewall"},
		{true, false, `{"version":1,"method":"exit-node","selected":true}`, `{"version":2}` + "\n", "version 2"},
		{true, false, `{"version":1,"method":"exit-node","selected":true}`, "", "no answer"},
		{true, false, `{"version":1,"method":"exit-node","selected":true}`, "what\n", "cannot be read"},
		{true, false, `{"version":1,"method":"exit-node","selected":true}`, `{"version":1`, "no answer"},
	} {
		answers <- c.answer
		err := tellExitGate(socket, c.selected, c.lan)
		if got := strings.TrimSpace(<-requests); got != c.request {
			t.Errorf("request %s, want %s", got, c.request)
		}
		if (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("answer %q: %v, want %q", c.answer, err, c.err)
		}
	}
	ln.Close()
	if err := tellExitGate(socket, true, false); err == nil {
		t.Error("a service that does not run confirmed")
	}
}
