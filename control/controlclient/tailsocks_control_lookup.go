// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlclient

import (
	"context"
	"net/http"

	"tailscale.com/tailcfg"
)

// fetchServerKeys is loadServerPubKeys. With TailSocks' candidates for the
// control server's address (net/controladdr), it also checks the key that a
// server there has sent, before it is used for anything.
//
// The request then has connections of its own. Candidates are only for what
// checks a key, and c.httpc also answers the server's pings without one. It
// may use any connection that it has for a request, whoever asked for that,
// and it finishes a connection whose request has ended. So a context alone
// would not keep a ping from a candidate, or a later request for the key from
// the candidate of an earlier one.
func (c *Direct) fetchServerKeys(ctx context.Context) (*tailcfg.OverTLSPublicKeyResponse, error) {
	tr, ok := c.httpc.Transport.(*http.Transport)
	if c.controlAddress == nil || !ok {
		return loadServerPubKeys(ctx, c.httpc, c.serverURL)
	}
	tr = tr.Clone()
	defer tr.CloseIdleConnections() // also those that are ready only later
	httpc := *c.httpc
	httpc.Transport = tr

	try := c.controlAddress.Try()
	tryCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	keys, err := loadServerPubKeys(try.Context(tryCtx), &httpc, c.serverURL)
	if err == nil {
		err = try.CheckKey(keys.PublicKey)
	}
	if err != nil {
		try.Failed(ctx)
		return nil, err
	}
	return keys, nil
}
