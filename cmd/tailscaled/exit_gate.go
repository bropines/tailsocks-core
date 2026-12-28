// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

// TailSocks desktop: the exit node kill switch of a tailscaled with a kernel
// TUN, where traffic does not pass tailscaled's dials. There a system service
// blocks the internet with firewall rules of its own that stay after a crash
// of tailscaled (docs/TUN.md in the desktop repository). The rules must be
// there before an exit node is used: one second later, a crash in between
// would let traffic out directly.
//
// So tailscaled tells the service what the prefs select before it uses them,
// and waits for the answer. TS_EXIT_GATE is the service's socket, or on
// Windows its named pipe. The request
// is one line, {"version":1,"method":"exit-node","selected":true,"lan":false},
// and so is the answer, which has an "error" if the service could not do it.
//
//   - An exit node is selected, or the local network beside it changes: the
//     service must confirm. If it does not, tailscaled ends, before the prefs
//     are saved or used. Going on would mean an exit node without the block
//     that the person asked for.
//   - No exit node is selected: the service may open its block. If it cannot
//     be told, it is told again later; until then the block stays, which is
//     safe.
//
// What the service was told last is all it knows after a crash of tailscaled,
// so "no exit node" is never said before it is true.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime"
	"sync"
	"time"

	"tailscale.com/safesocket"
	"tailscale.com/types/logger"
)

const (
	exitGateTimeout = 3 * time.Second // for one answer; the service only changes rules
	exitGateTries   = 5               // for a selected exit node, with waits of 0.2 s and more between them
	exitGateLater   = 2 * time.Second // between attempts to say that none is selected
)

type exitGate struct {
	logf  logger.Logf
	tell  func(selected, lan bool) error
	fatal func(format string, a ...any)
	sleep func(time.Duration)

	mu            sync.Mutex
	told          bool // the service has confirmed selected and lan
	selected, lan bool
	seq           int // counts the calls of set, for the goroutine that tells later
}

func newExitGate(logf logger.Logf, socket string) *exitGate {
	return &exitGate{
		logf: logf,
		tell: func(selected, lan bool) error {
			// The service's block has no part for the local network on
			// Windows: it stays closed there, and the service must not be
			// told otherwise, or its status would say that it is open.
			return tellExitGate(socket, selected, lan && runtime.GOOS != "windows")
		},
		fatal: log.Fatalf,
		sleep: time.Sleep,
	}
}

// set is tsdial.ExitGuard's Gate.
func (g *exitGate) set(selected, lan bool) {
	lan = selected && lan
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.told && g.selected == selected && g.lan == lan {
		return
	}
	g.seq++
	g.told, g.selected, g.lan = false, selected, lan
	if !selected {
		if err := g.tell(false, false); err != nil {
			g.logf("exit node kill switch: the TUN service was not told that no exit node is selected, so it may go on blocking: %v", err)
			go g.later(g.seq)
			return
		}
		g.told = true
		return
	}
	var err error
	for try := range exitGateTries {
		if try > 0 {
			g.sleep(200 * time.Millisecond << (try - 1))
		}
		if err = g.tell(true, lan); err == nil {
			g.told = true
			return
		}
	}
	g.fatal("exit node kill switch: the TUN service did not confirm its block, so the exit node is not used and tailscaled ends: %v", err)
}

// later tells the service that no exit node is selected, until that works or
// is no longer true.
func (g *exitGate) later(seq int) {
	for {
		g.sleep(exitGateLater)
		g.mu.Lock()
		if g.seq != seq {
			g.mu.Unlock()
			return
		}
		err := g.tell(false, false)
		g.told = err == nil
		g.mu.Unlock()
		if err == nil {
			g.logf("exit node kill switch: the TUN service knows now that no exit node is selected")
			return
		}
	}
}

func tellExitGate(socket string, selected, lan bool) error {
	// A Unix socket, or on Windows the service's named pipe, which lets the
	// service see the token and the number of this process.
	ctx, cancel := context.WithTimeout(context.Background(), exitGateTimeout)
	defer cancel()
	c, err := safesocket.ConnectContext(ctx, socket)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(exitGateTimeout))
	req, err := json.Marshal(struct {
		Version  int    `json:"version"`
		Method   string `json:"method"`
		Selected bool   `json:"selected"`
		LAN      bool   `json:"lan,omitempty"`
	}{1, "exit-node", selected, lan})
	if err != nil {
		return err
	}
	if _, err := c.Write(append(req, '\n')); err != nil {
		return err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("no answer: %w", err)
	}
	var resp struct {
		Version int `json:"version"`
		Error   *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("the answer cannot be read: %w", err)
	}
	if resp.Error != nil {
		return errors.New(resp.Error.Message)
	}
	if resp.Version != 1 {
		return fmt.Errorf("the TUN service speaks version %d, tailscaled speaks 1", resp.Version)
	}
	return nil
}
