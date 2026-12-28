// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux || android

package netns

import (
	"syscall"

	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
)

// bypassControl is upstream's binding: macOS binds to the default route's
// interface (IP_BOUND_IF), Windows to the default route's interface that is
// not a Tailscale adapter (IP_UNICAST_IF).
func bypassControl(logf logger.Logf, netMon *netmon.Monitor) func(network, address string, c syscall.RawConn) error {
	return control(logf, netMon)
}
