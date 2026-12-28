// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package taildrop

import "tailscale.com/ipn/ipnlocal"

// watchSender checks more often whether the sender of h is still there, until
// stop is called. It does nothing unless TS_TAILDROP_WATCH_SENDER is set; see
// net/senderwatch. (TailSocks desktop)
func watchSender(h ipnlocal.PeerAPIHandler) (stop func()) {
	if w, ok := h.(interface{ WatchSender() (stop func()) }); ok {
		return w.WatchSender()
	}
	return func() {}
}
