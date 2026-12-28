// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/types/ipproto"
)

func TestFresh(t *testing.T) {
	var at atomic.Int64
	if fresh(&at, time.Hour) {
		t.Error("fresh before the first read")
	}
	for _, tt := range []struct {
		age  time.Duration
		want bool
	}{{0, true}, {time.Minute, true}, {time.Hour + time.Minute, false}, {-time.Minute, false}, {-24 * time.Hour, false}} {
		at.Store(freshNow() - int64(tt.age))
		if got := fresh(&at, time.Hour); got != tt.want {
			t.Errorf("read %v ago, for an hour: got %v, want %v", tt.age, got, tt.want)
		}
	}
	if a, b := freshNow(), freshNow(); a <= 0 || b < a {
		t.Errorf("freshNow gave %d, then %d", a, b)
	}
}

// What is remembered from a time that is still to come, as after the wall
// clock was set back, is read again. Nor does a read by the wall clock pass
// for new here: it would be decades ahead.
func TestClosingWithTheClockSetBack(t *testing.T) {
	for name, ahead := range map[string]int64{
		"an hour ahead": freshNow() + int64(time.Hour), "the wall clock": time.Now().UnixNano(),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(text string) {
				if err := os.WriteFile(filepath.Join(dir, tailnetReachName), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			sock := filepath.Join(dir, "tailscaled.sock")
			write("mode default\n")
			a := newLoopbackAllow(t.Logf, sock, nil)
			if !a.allow(ipproto.TCP, 48115) {
				t.Fatal("policy: not open at first")
			}
			write("mode default\nclose tcp 48115\n")
			a.readAt.Store(ahead)
			if a.allow(ipproto.TCP, 48115) {
				t.Error("policy: still open")
			}

			f := newRemoteForwarder(t.Logf, sock, true)
			if err := os.MkdirAll(filepath.Dir(f.switchFile), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.switchFile, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if !f.keeps(remoteManagementPort) {
				t.Fatal("remote management: not on at first")
			}
			if err := os.Remove(f.switchFile); err != nil {
				t.Fatal(err)
			}
			f.readAt.Store(ahead)
			if f.keeps(remoteManagementPort) {
				t.Error("remote management: still on")
			}
		})
	}
}

// Whatever reads at the same time, nobody gets the old policy once it has been
// replaced and its time is over.
func TestClosingWhileManyRead(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, tailnetReachName)
	write := func(text string) {
		if err := os.WriteFile(file+".new", []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(file+".new", file); err != nil {
			t.Fatal(err)
		}
	}
	write("mode default\n")
	a := newLoopbackAllow(t.Logf, filepath.Join(dir, "tailscaled.sock"), nil)
	stop := make(chan bool)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					a.allow(ipproto.TCP, 48115)
				}
			}
		})
	}
	time.Sleep(50 * time.Millisecond)
	write("mode default\nclose tcp 48115\n")
	time.Sleep(tailnetReachTTL + 500*time.Millisecond)
	for range 1000 {
		if a.allow(ipproto.TCP, 48115) {
			t.Error("still open")
			break
		}
	}
	close(stop)
	wg.Wait()
}
