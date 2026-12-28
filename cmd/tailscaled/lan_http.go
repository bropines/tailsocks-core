// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy

package main

// TailSocks Desktop: how long clients of lan_proxy.go can keep a connection to
// the HTTP proxy without the password. There is no limit on how often they
// try it, and none on what clients with the password do.

import (
	"net/http"
	"time"
)

// lanHeaderTimeout is handshakeTimeout of net/socks5 for the HTTP proxy: until
// then a client needs no password. It is also how long a client without it has
// to take the answer and to send the rest of its request.
const lanHeaderTimeout = 10 * time.Second

// newLANHTTP returns the server for clients of the local network. net/http
// would answer "OPTIONS *" without the handler, and so without the password.
func newLANHTTP(h http.Handler) *http.Server {
	return &http.Server{
		Handler:                      h,
		ConnContext:                  httpConnContext,
		ReadHeaderTimeout:            lanHeaderTimeout,
		DisableGeneralOptionsHandler: true,
	}
}

// lanRefused ends the connection of a client of the local network after the
// answer that it needs the password. net/http would wait for its next request,
// or for the rest of this one, for as long as the client likes.
func lanRefused(w http.ResponseWriter, r *http.Request) {
	if !proxyFromLAN(r.Context()) {
		return
	}
	w.Header().Set("Connection", "close")
	// They only fail if the connection has already ended.
	c, end := http.NewResponseController(w), time.Now().Add(lanHeaderTimeout)
	c.SetReadDeadline(end)
	c.SetWriteDeadline(end)
}
