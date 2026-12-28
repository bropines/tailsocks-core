// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"fmt"

	"tailscale.com/net/dns"
	"tailscale.com/types/logger"
)

// cleanUpRules does all of --cleanup where dns.HookCleanUpRules is set, which
// is on Windows. The rest of --cleanup never did anything there: there is no
// router cleanup, and dns.CleanUp needs the adapter. It runs before anything
// that needs the network or writes files. Without --cleanup it does nothing: a
// proxy must not touch the rules of the TUN service.
func cleanUpRules(logf logger.Logf) (done bool, err error) {
	f, ok := dns.HookCleanUpRules.GetOk()
	if !args.cleanUp || !ok {
		return false, nil
	}
	if err := f(logf); err != nil {
		return true, fmt.Errorf("cleanup: %w", err)
	}
	return true, nil
}
