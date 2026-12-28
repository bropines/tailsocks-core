// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package senderwatch

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
)

// fakeEndpoint keeps the options. A real connection is in package taildrop's
// tests.
type fakeEndpoint struct {
	now  Limits
	fail tcpip.Error // setting the idle time fails with it, once
	sets int
}

func (f *fakeEndpoint) SetSockOpt(o tcpip.SettableSocketOption) tcpip.Error {
	f.sets++
	switch o := o.(type) {
	case *tcpip.KeepaliveIdleOption:
		if err := f.fail; err != nil {
			f.fail = nil
			return err
		}
		f.now.Idle = time.Duration(*o)
	case *tcpip.KeepaliveIntervalOption:
		f.now.Interval = time.Duration(*o)
	}
	return nil
}

func (f *fakeEndpoint) SetSockOptInt(o tcpip.SockOptInt, v int) tcpip.Error {
	f.sets++
	if o == tcpip.KeepaliveCountOption {
		f.now.Probes = v
	}
	return nil
}

func (f *fakeEndpoint) GetSockOpt(o tcpip.GettableSocketOption) tcpip.Error {
	switch o := o.(type) {
	case *tcpip.KeepaliveIdleOption:
		*o = tcpip.KeepaliveIdleOption(f.now.Idle)
	case *tcpip.KeepaliveIntervalOption:
		*o = tcpip.KeepaliveIntervalOption(f.now.Interval)
	}
	return nil
}

func (f *fakeEndpoint) GetSockOptInt(tcpip.SockOptInt) (int, tcpip.Error) { return f.now.Probes, nil }

var netstackDefault = Limits{Idle: 2 * time.Hour, Interval: 75 * time.Second, Probes: 9}

func TestWatchSenderOnlyWhileReceiving(t *testing.T) {
	ep := &fakeEndpoint{now: netstackDefault}
	c := New(nil, ep, Default, t.Logf)
	want := func(when string, want Limits) {
		t.Helper()
		if ep.now != want {
			t.Errorf("%s: %+v, want %+v", when, ep.now, want)
		}
	}
	want("a connection without a file", netstackDefault)
	if ep.sets != 0 {
		t.Errorf("%d options were set for a connection without a file", ep.sets)
	}
	stopOne := c.WatchSender()
	want("one file", Default)
	stopTwo := c.WatchSender() // both over HTTP/2
	stopOne()
	stopOne() // a second time must not count for the other file
	want("the other file", Default)
	stopTwo()
	want("after both", netstackDefault)
	stop := c.WatchSender()
	want("the next file", Default)
	stop()
	want("after it", netstackDefault)
}

// The limits are never only partly there, or left behind.
func TestWatchSenderFails(t *testing.T) {
	ep := &fakeEndpoint{now: netstackDefault, fail: &tcpip.ErrInvalidOptionValue{}}
	var log strings.Builder
	c := New(nil, ep, Default, func(format string, a ...any) { fmt.Fprintf(&log, format, a...) })
	c.WatchSender()()
	if ep.now != netstackDefault || !strings.Contains(log.String(), "idle time") {
		t.Errorf("left %+v, the log: %s", ep.now, &log)
	}
}

func TestDefaultLimits(t *testing.T) {
	if got := Default.Longest(); got != 75*time.Second || got >= 3*time.Minute {
		t.Errorf("a sender that is gone is noticed after %v", got)
	}
	if Default.Probes < 2 {
		t.Error("one lost packet would end a transfer")
	}
}
