// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import (
	"context"
	"net/netip"
)

// TailSocks Desktop: a check of each address that UserDial is about to dial,
// for some of its callers. A name is asked about only once it is resolved, so
// it does not matter how it is written, and nothing is connected before. So a
// refused client also does not learn which ports are open.

type dialCheckKey struct{}

// WithDialCheck returns a context with which UserDial dials an address only if
// check returns nil for it. network is the one given to UserDial.
func WithDialCheck(ctx context.Context, check func(network string, ipp netip.AddrPort) error) context.Context {
	return context.WithValue(ctx, dialCheckKey{}, check)
}

func checkDial(ctx context.Context, network string, ipp netip.AddrPort) error {
	if check, ok := ctx.Value(dialCheckKey{}).(func(string, netip.AddrPort) error); ok {
		return check(network, ipp)
	}
	return nil
}
