// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

// TailSocks desktop: the last resort for finding the control server. The TUN
// service may ask the DNS of the current network for its name, outside the
// tunnel, if its owner allowed that (docs/TUN.md in the desktop repository);
// see net/controladdr. tailscaled itself never asks. It names its profile on
// the service's channel for administrators, and the service decides the rest.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync/atomic"
	"time"

	"tailscale.com/net/controladdr"
	"tailscale.com/safesocket"
)

// controlLookupTimeout is more than the service needs: some seconds to find
// the network, and up to 9 for the lookup.
const controlLookupTimeout = 20 * time.Second

// maxLookupWait is more than the service ever waits between two lookups. If
// the status says that it waits longer, the clock was set back, and only the
// service itself can tell.
const maxLookupWait = 15 * time.Minute

// lookupStatus is the part of the service's status about this. The status is
// for every user, so to know it before asking gives tailscaled no new rights.
type lookupStatus struct {
	On    bool   `json:"control_lookup"` // the owner allows it
	After string `json:"lookup_after"`   // no lookup before this time
}

// lastLookupStatus is from the last status, or nil if that could not be read.
var lastLookupStatus atomic.Pointer[lookupStatus]

// state is for controladdr.EnableLookup. A nil one says no.
func (s *lookupStatus) state(now time.Time) (on, ready bool) {
	if s == nil || !s.On {
		return false, false
	}
	if s.After == "" {
		return true, true
	}
	after, err := time.Parse(time.RFC3339, s.After)
	return true, err == nil && (!now.Before(after) || after.Sub(now) > maxLookupWait)
}

// enableControlLookup is called only if the TUN service blocks (TS_EXIT_GATE).
func enableControlLookup(socket string) {
	controladdr.EnableLookup(
		func() (on, ready bool) { return lastLookupStatus.Load().state(time.Now()) },
		func(ctx context.Context, profile string) (string, []netip.Addr, error) {
			return askControlLookup(ctx, socket, profile)
		})
}

func askControlLookup(ctx context.Context, socket, profile string) (url string, ips []netip.Addr, err error) {
	ctx, cancel := context.WithTimeout(ctx, controlLookupTimeout)
	defer cancel()
	c, err := safesocket.ConnectContext(ctx, socket)
	if err != nil {
		return "", nil, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })() // also if it is cancelled
	req, err := json.Marshal(struct {
		Version int    `json:"version"`
		Method  string `json:"method"`
		Profile string `json:"profile"`
	}{1, "control-lookup", profile})
	if err != nil {
		return "", nil, err
	}
	if _, err := c.Write(append(req, '\n')); err != nil {
		return "", nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(c, maxServiceStatus)).ReadBytes('\n')
	if err != nil {
		return "", nil, fmt.Errorf("no answer from the TUN service: %w", err)
	}
	var resp struct {
		Version int `json:"version"`
		Lookup  *struct {
			URL       string       `json:"url"`
			Addresses []netip.Addr `json:"addresses"`
		} `json:"lookup"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	switch err := json.Unmarshal(line, &resp); {
	case err != nil:
		return "", nil, fmt.Errorf("the answer of the TUN service cannot be read: %w", err)
	case resp.Error != nil:
		return "", nil, errors.New(resp.Error.Message)
	case resp.Version != 1 || resp.Lookup == nil:
		return "", nil, errors.New("the TUN service did not say what it found")
	}
	return resp.Lookup.URL, resp.Lookup.Addresses, nil
}
