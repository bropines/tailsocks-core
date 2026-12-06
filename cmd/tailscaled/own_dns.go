package main

// TailSocks (patch 42-own-dns): in userspace-networking
// mode the proxies look names up with tailscaled's own resolver, never with the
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

func setOwnDNS(dialer *tsdial.Dialer, sys *tsd.System) error {
	dm, ok := sys.DNSManager.GetOK()
	if !ok || dm == nil {
		return errors.New("userspace-networking needs tailscaled's DNS resolver for the proxies' names")
	}
	if err := dialer.SetProxyDoH(os.Getenv("TS_PROXY_DNS_DOH")); err != nil {
		return fmt.Errorf("TS_PROXY_DNS_DOH: %w", err)
	}
	dialer.SetOwnResolver(dm)
	return nil
}
