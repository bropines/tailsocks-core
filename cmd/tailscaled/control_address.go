// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

// TailSocks desktop: whether the last address of the control server may be
// used now; see net/controladdr. Only the TUN service knows whether its block
// is on, so it is asked each time, once there is an address. Its "status" is
// for every user and changes nothing.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"tailscale.com/net/controladdr"
	"tailscale.com/net/tsdial"
	"tailscale.com/safesocket"
	"tailscale.com/types/logger"
)

// maxServiceStatus is more than any status has.
const maxServiceStatus = 1 << 20

// enableControlAddress is called only if the TUN service blocks (TS_EXIT_GATE).
func enableControlAddress(g *tsdial.ExitGuard, logf logger.Logf, socket string) {
	controladdr.Enable(func() bool {
		if !g.Enforcing() {
			return false // the block is only for an exit node
		}
		on, err := serviceBlocks(socket)
		if err != nil {
			logf("whether the TUN service blocks is not known, so the last address of the control server is not used: %v", err)
		}
		return on
	})
}

// serviceBlocks reports whether the service at socket says that its block is
// on. Everything else, also "unknown", is no. It also keeps what the status
// says about the lookup in the network's DNS, see control_lookup.go.
func serviceBlocks(socket string) (bool, error) {
	var lookup *lookupStatus
	defer func() { lastLookupStatus.Store(lookup) }()
	ctx, cancel := context.WithTimeout(context.Background(), exitGateTimeout)
	defer cancel()
	c, err := safesocket.ConnectContext(ctx, socket)
	if err != nil {
		return false, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(exitGateTimeout))
	if _, err := io.WriteString(c, `{"version":1,"method":"status"}`+"\n"); err != nil {
		return false, err
	}
	line, err := bufio.NewReader(io.LimitReader(c, maxServiceStatus)).ReadBytes('\n')
	if err != nil {
		return false, fmt.Errorf("no answer: %w", err)
	}
	var resp struct {
		Version int `json:"version"`
		Status  *struct {
			Block string `json:"block"`
			lookupStatus
		} `json:"status"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	switch err := json.Unmarshal(line, &resp); {
	case err != nil:
		return false, fmt.Errorf("the answer cannot be read: %w", err)
	case resp.Error != nil:
		return false, errors.New(resp.Error.Message)
	case resp.Version != 1 || resp.Status == nil:
		return false, errors.New("the answer has no status that tailscaled knows")
	}
	lookup = &resp.Status.lookupStatus
	return resp.Status.Block == "on", nil
}
