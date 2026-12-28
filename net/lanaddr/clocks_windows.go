// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package lanaddr

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var queryUnbiasedInterruptTime = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryUnbiasedInterruptTime")

// systemClocks expects that QueryUnbiasedInterruptTime stops in sleep, that
// GetTickCount64 does not, and that nobody can set them. No description of
// that was at hand, so the wall clock is there as well, see [Clocks].
func systemClocks() (Clocks, error) {
	if err := queryUnbiasedInterruptTime.Find(); err != nil {
		return nil, err
	}
	var t uint64 // in 100 ns
	if ok, _, err := queryUnbiasedInterruptTime.Call(uintptr(unsafe.Pointer(&t))); ok == 0 {
		return nil, fmt.Errorf("QueryUnbiasedInterruptTime: %w", err)
	}
	return Clocks{time.Duration(t) * 100, windows.DurationSinceBoot(), time.Duration(time.Now().UnixNano())}, nil
}
