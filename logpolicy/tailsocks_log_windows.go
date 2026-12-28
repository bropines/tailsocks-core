// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package logpolicy

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// lockOwnLog takes the lock until f is closed. ok is false without an error if
// somebody else has it. go/internal/lock takes the same one. It is far behind
// the end of the file, because Windows keeps others from a locked part.
func lockOwnLog(f *os.File) (ok bool, err error) {
	err = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, &windows.Overlapped{OffsetHigh: 1 << 30})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	if err != nil {
		return false, os.NewSyscallError("LockFileEx", err)
	}
	return true, nil
}
