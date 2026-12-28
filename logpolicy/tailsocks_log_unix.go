// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || darwin

package logpolicy

import (
	"errors"
	"os"
	"syscall"
)

// lockOwnLog takes the lock until f is closed. ok is false without an error if
// somebody else has it. go/internal/lock takes the same one.
func lockOwnLog(f *os.File) (ok bool, err error) {
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return false, nil
	}
	if err != nil {
		return false, os.NewSyscallError("flock", err)
	}
	return true, nil
}
