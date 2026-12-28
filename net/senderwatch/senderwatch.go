// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package senderwatch notices sooner that a Taildrop sender is gone, while a
// file is being received from it. (TailSocks desktop)
//
// A sender that ends without closing its connection leaves a receiver that
// only reads. netstack asks after two hours whether it is still there, and
// until then the receiver refuses another file with the same name.
//
// Every connection of netstack already has a keepalive timer, so this starts
// no timer and no goroutine. It only gives that one other times while a file
// is being received: netstack sends an empty segment after a time without any
// from the sender, and gives up after some more without an answer. The
// sender's TCP answers, not the program. So a sender that has nothing to send
// for hours stays, and so does one that sends slowly.
package senderwatch

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"tailscale.com/types/logger"
)

// Limits say when a connection counts as broken.
type Limits struct {
	Idle     time.Duration // without a segment, before the first probe
	Interval time.Duration // between two probes, and after the last one
	Probes   int           // without an answer; then no more are sent
}

// Default is what tailscaled uses. Its Longest must be shorter than the three
// minutes for which the TailSocks of the sender tries to send a file again.
var Default = Limits{Idle: 15 * time.Second, Interval: 15 * time.Second, Probes: 4}

// Longest is how long a sender that is gone can go unnoticed. One that was
// started again with the same address answers the first probe with a reset.
func (limits Limits) Longest() time.Duration {
	return limits.Idle + time.Duration(limits.Probes)*limits.Interval
}

// Endpoint is the part of tcpip.Endpoint that is needed.
type Endpoint interface {
	SetSockOpt(tcpip.SettableSocketOption) tcpip.Error
	SetSockOptInt(tcpip.SockOptInt, int) tcpip.Error
	GetSockOpt(tcpip.GettableSocketOption) tcpip.Error
	GetSockOptInt(tcpip.SockOptInt) (int, tcpip.Error)
}

// Conn is a connection whose sender can be watched.
type Conn struct {
	*gonet.TCPConn
	ep     Endpoint
	limits Limits
	logf   logger.Logf

	mu       sync.Mutex
	watchers int // more than one with HTTP/2
	before   Limits
}

// New returns c, whose endpoint is ep. Its keepalive must be on. Until
// WatchSender nothing changes.
func New(c *gonet.TCPConn, ep Endpoint, limits Limits, logf logger.Logf) *Conn {
	return &Conn{TCPConn: c, ep: ep, limits: limits, logf: logf}
}

// WatchSender uses the limits until stop is called, and then what was there
// before. If that does not work, the log says so, and the transfer goes on.
func (c *Conn) WatchSender() (stop func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.watchers == 0 {
		before, err := get(c.ep)
		if err == nil {
			err = set(c.ep, c.limits)
			if err != nil {
				err = errors.Join(err, set(c.ep, before))
			}
		}
		if err != nil {
			c.logf("taildrop: whether the sender is still there is not checked more often: %v", err)
			return func() {}
		}
		c.before = before
	}
	c.watchers++
	return sync.OnceFunc(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.watchers--; c.watchers > 0 {
			return
		}
		if err := set(c.ep, c.before); err != nil {
			c.logf("taildrop: whether the sender is still there is still checked more often: %v", err)
		}
	})
}

func get(ep Endpoint) (limits Limits, err error) {
	var idle tcpip.KeepaliveIdleOption
	var interval tcpip.KeepaliveIntervalOption
	if e := ep.GetSockOpt(&idle); e != nil {
		return limits, fmt.Errorf("reading the idle time: %s", e)
	}
	if e := ep.GetSockOpt(&interval); e != nil {
		return limits, fmt.Errorf("reading the interval: %s", e)
	}
	probes, e := ep.GetSockOptInt(tcpip.KeepaliveCountOption)
	if e != nil {
		return limits, fmt.Errorf("reading the number of probes: %s", e)
	}
	return Limits{Idle: time.Duration(idle), Interval: time.Duration(interval), Probes: probes}, nil
}

func set(ep Endpoint, limits Limits) error {
	idle, interval := tcpip.KeepaliveIdleOption(limits.Idle), tcpip.KeepaliveIntervalOption(limits.Interval)
	if e := ep.SetSockOptInt(tcpip.KeepaliveCountOption, limits.Probes); e != nil {
		return fmt.Errorf("setting the number of probes: %s", e)
	}
	if e := ep.SetSockOpt(&interval); e != nil {
		return fmt.Errorf("setting the interval: %s", e)
	}
	if e := ep.SetSockOpt(&idle); e != nil {
		return fmt.Errorf("setting the idle time: %s", e)
	}
	return nil
}
