// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows && (!linux || android) && (!darwin || ios)

package lanaddr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// KindOf never offers anything here.
func KindOf(i Interface) (Kind, error) {
	return "", fmt.Errorf("%s: %w: this system is not supported", i.Name, ErrNotLocal)
}

var errSystem = errors.New("this system is not supported")

func listenConfig(Interface) net.ListenConfig {
	return net.ListenConfig{Control: func(string, string, syscall.RawConn) error { return errSystem }}
}

func listenUDP(context.Context, Interface, netip.Addr) (net.PacketConn, error) {
	return nil, errSystem
}

func checkClient(Interface, netip.Addr, func(Interface) (Kind, error)) error { return errSystem }

func checkUDP(func(Interface) (Kind, error)) error { return errSystem }
