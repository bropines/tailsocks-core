// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux && !darwin && !windows

package logpolicy

import (
	"errors"
	"os"
)

func lockOwnLog(*os.File) (bool, error) { return false, errors.ErrUnsupported }
