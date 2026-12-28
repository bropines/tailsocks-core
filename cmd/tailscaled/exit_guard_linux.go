// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import "tailscale.com/net/exitblock"

func setExitBlock(on bool) (errV4, errV6 error) { return exitblock.Set(on) }
