// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios

package lanaddr

import (
	"time"

	"golang.org/x/sys/unix"
)

// systemClocks are the two that clock_gettime(3) describes: CLOCK_UPTIME_RAW
// "does not increment while the system is asleep", and goes on otherwise "in
// the same manner as CLOCK_MONOTONIC_RAW", which also goes on in sleep.
// Neither is adjusted, and only CLOCK_REALTIME can be set. Anybody can read
// them, since macOS 10.12.
func systemClocks() (Clocks, error) {
	var all Clocks
	for _, id := range []int32{unix.CLOCK_UPTIME_RAW, unix.CLOCK_MONOTONIC_RAW} {
		var t unix.Timespec
		if err := unix.ClockGettime(id, &t); err != nil {
			return nil, err
		}
		all = append(all, time.Duration(t.Nano()))
	}
	return all, nil
}
