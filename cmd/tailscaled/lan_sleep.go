// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy

package main

// TailSocks Desktop: sleep, for lan_proxy.go.
//
// After sleep, addresses stay open if checks still confirm the same chosen
// interface and address, and close with the reason if not certain. netmon
// notices network changes only up to 15 seconds later, and not a short sleep.
// So the clocks are also compared before anything opens, for each new
// connection and each UDP port, and before the state is told. What they do not
// notice is in lanaddr.Clocks. Connections that are already open end once any
// of this closes their address.

import (
	"errors"
	"fmt"
	"sync"

	"tailscale.com/net/lanaddr"
)

// lanSlept is the problem after sleep.
func lanSlept(err error) lanProblem {
	why := errors.New("this computer was asleep, so it can be in another network now, with the same address")
	if err != nil {
		why = fmt.Errorf("%w (%w)", why, err)
	}
	return lanProblem{lanClosedSleep, why}
}

// lanSleep notices sleep since the layer has read the clocks. Without them it
// never finds a problem, and then only netmon does: the layer is older.
type lanSleep struct {
	read func() (lanaddr.Clocks, error) // replaced in tests

	mu   sync.Mutex
	last lanaddr.Clocks // when they last agreed
}

func newLANSleep(cfg *lanConfig) *lanSleep {
	s := &lanSleep{read: lanaddr.ReadClocks}
	if !cfg.Return { // then sleep does not matter
		s.last = cfg.Clocks
	}
	return s
}

func (s *lanSleep) active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last != nil
}

// problem returns none if this computer has certainly not slept, as far as
// the clocks show.
func (s *lanSleep) problem() lanProblem {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		return lanProblem{}
	}
	now, err := s.read()
	if err == nil {
		err = s.last.Agree(now)
	}
	switch {
	case errors.Is(err, lanaddr.ErrSlept):
		s.last = now
		return lanSlept(err)
	case err != nil:
		return lanProblem{lanClosedUnknown, fmt.Errorf("it is not known whether this computer was asleep: %w", err)}
	}
	// What the wall clock may be off by grows with the time since then. So a
	// short sleep that only it shows would be missed after a long time.
	s.last = now
	return lanProblem{}
}

// checkSleep closes what is not certain to be in the same network after sleep.
func (p *lanProxy) checkSleep() {
	if !p.sleep.active() {
		return
	}
	ifaces, readErr := p.read()
	p.checkSleepWith(ifaces, readErr)
}

func (p *lanProxy) checkSleepWith(ifaces []lanaddr.Interface, readErr error) {
	if !p.sleep.active() {
		return
	}
	if slept := p.sleep.problem(); slept.code != "" {
		p.checkWith(ifaces, readErr, slept, false)
	}
}

// checksSleep says that "open" in the state also means that there was no sleep
// since the layer has read the clocks, or that it does not matter.
func (p *lanProxy) checksSleep() bool { return p.cfg.Return || p.cfg.Clocks != nil }
