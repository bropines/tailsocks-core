// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import "context"

type withoutProxyKey struct{}

// WithoutProxy makes SystemDial ignore the SOCKS5 proxy of ALL_PROXY. That
// proxy is for tailscaled's own connections, not for what it forwards for the
// user. It changes nothing else: not what is dialed, not whether it goes
// through Tailscale, and not what ExitGuard decides. (TailSocks desktop)
func WithoutProxy(ctx context.Context) context.Context {
	return context.WithValue(ctx, withoutProxyKey{}, true)
}

func isWithoutProxy(ctx context.Context) bool {
	return ctx.Value(withoutProxyKey{}) != nil
}
