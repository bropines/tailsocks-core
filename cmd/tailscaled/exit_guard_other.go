// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux

package main

func setExitBlock(bool) (errV4, errV6 error) { return nil, nil }
