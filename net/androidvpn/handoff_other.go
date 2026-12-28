// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux

package androidvpn

import (
	"errors"
	"io"
	"os"
	"time"

	"tailscale.com/types/logger"
)

// SocketName is the socket's file name, beside tailscaled.sock.
const SocketName = "tun-swap.sock"

var errNotLinux = errors.New("android VPN devices are swapped on Linux only")

// Serve is Linux-only; see handoff.go.
func Serve(string, logger.Logf, func(fd int, egress bool) (string, error)) (io.Closer, error) {
	return nil, errNotLinux
}

// Send is Linux-only; see handoff.go.
func Send(string, *os.File, bool, time.Duration) (string, error) {
	return "", errNotLinux
}
