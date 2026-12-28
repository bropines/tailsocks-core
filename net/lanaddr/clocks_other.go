// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows && (!linux || android) && (!darwin || ios)

package lanaddr

func systemClocks() (Clocks, error) { return nil, errSystem }
