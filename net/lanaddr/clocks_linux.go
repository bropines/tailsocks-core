// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package lanaddr

import (
	"time"

	"golang.org/x/sys/unix"
)

// systemClocks expects that CLOCK_MONOTONIC stops in sleep, that CLOCK_BOOTTIME
// does not, and that nobody can set them. The kernel's headers only name them,
// so the wall clock is there as well, see [Clocks].
func systemClocks() (Clocks, error) {
	var all Clocks
	for _, id := range []int32{unix.CLOCK_MONOTONIC, unix.CLOCK_BOOTTIME, unix.CLOCK_REALTIME} {
		var t unix.Timespec
		if err := unix.ClockGettime(id, &t); err != nil {
			return nil, err
		}
		all = append(all, time.Duration(t.Nano()))
	}
	return all, nil
}
