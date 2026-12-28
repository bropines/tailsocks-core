// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netns

// SetWrapDialerForTest sets what stands for the SOCKS5 proxy of ALL_PROXY,
// which x/net reads only once. (TailSocks desktop)
func SetWrapDialerForTest(f func(Dialer) Dialer) (restore func()) {
	old := wrapDialer
	wrapDialer = f
	return func() { wrapDialer = old }
}
