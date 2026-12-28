// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

// WatchSender checks more often whether the device at the other end of h's
// connection is still there, until stop is called. It does nothing unless
// netstack accepted the connection with TS_TAILDROP_WATCH_SENDER set; see
// net/senderwatch. (TailSocks desktop)
func (h *peerAPIHandler) WatchSender() (stop func()) {
	if c, ok := h.conn.(interface{ WatchSender() (stop func()) }); ok {
		return c.WatchSender()
	}
	return func() {}
}
