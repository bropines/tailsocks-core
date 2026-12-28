// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

// TailSocks (patch 42-own-dns): in userspace-networking and Native TUN
// modes the proxies look names up with tailscaled's own resolver, never with the
// system's; see net/tsdial/own_dns.go.
//
//	TS_PROXY_DNS_DOH=URL  a DNS-over-HTTPS server for the other names than the
//	                      tailnet's, reached through the exit node like the
//	                      user's connections. If it is wrong, tailscaled does
//	                      not start

import (
	"errors"
	"fmt"
	"os"

	"tailscale.com/net/tsdial"
	"tailscale.com/tsd"
)

func configureProxyDNS(dialer *tsdial.Dialer, sys *tsd.System, onlyNetstack, nativeVPN bool) error {
	if !onlyNetstack && !nativeVPN {
		return nil
	}
	dm, ok := sys.DNSManager.GetOK()
	if !ok || dm == nil {
		return errors.New("proxy DNS requires tailscaled's resolver")
	}
	if err := dialer.SetProxyDoH(os.Getenv("TS_PROXY_DNS_DOH")); err != nil {
		return fmt.Errorf("TS_PROXY_DNS_DOH: %w", err)
	}
	if nativeVPN {
		dialer.SetNativeVPNResolver(dm)
	} else {
		dialer.SetOwnResolver(dm)
	}
	return nil
}
