// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"net/netip"
	"os"
	"strings"
	"sync/atomic"

	"tailscale.com/net/tsaddr"
	"tailscale.com/types/dnstype"
)

var fallbackDNSOverride atomic.Pointer[string]

// SetFallbackDNS overrides TS_DNS_FALLBACK for noopManager.GetBaseConfig at runtime.
func SetFallbackDNS(raw string) {
	v := raw
	fallbackDNSOverride.Store(&v)
}

type noopManager struct{}

func (m noopManager) SetDNS(OSConfig) error  { return nil }
func (m noopManager) SupportsSplitDNS() bool { return false }
func (m noopManager) Close() error           { return nil }
func (m noopManager) GetBaseConfig() (OSConfig, error) {
	// TS_DNS_FALLBACK: inject upstream resolvers when the control plane provides
	// none (e.g. no exit node, no custom DNS in the admin console).
	// Set by the TailSocks bridge from the user-configured DnsFallbacks option.
	// Accepts comma-separated "1.2.3.4" or "1.2.3.4:53" entries.
	ns := os.Getenv("TS_DNS_FALLBACK")
	if p := fallbackDNSOverride.Load(); p != nil {
		ns = *p
	}
	if ns != "" {
		var nameservers []netip.Addr
		var resolvers []*dnstype.Resolver // TailSocks: with their ports, for quad-100's "." route
		for _, s := range strings.Split(ns, ",") {
			s = strings.TrimSpace(s)
			var ip netip.Addr
			if ipp, err := netip.ParseAddrPort(s); err == nil {
				ip = ipp.Addr()
			} else if a, err := netip.ParseAddr(s); err == nil {
				ip = a
			} else {
				continue
			}
			// Never forward to our own MagicDNS service IPs: with netstack
			// dialling of tailnet resolvers that would loop the resolver into
			// itself. Mirrors the Linux direct manager's filter.
			if ip == tsaddr.TailscaleServiceIP() || ip == tsaddr.TailscaleServiceIPv6() {
				continue
			}
			nameservers = append(nameservers, ip)
			resolvers = append(resolvers, &dnstype.Resolver{Addr: s})
		}
		if len(nameservers) > 0 {
			return OSConfig{Nameservers: nameservers, Resolvers: resolvers}, nil
		}
	}
	return OSConfig{}, ErrGetBaseConfigNotSupported
}

func NewNoopManager() (noopManager, error) {
	return noopManager{}, nil
}

func isNoopManager(c OSConfigurator) bool {
	_, ok := c.(noopManager)
	return ok
}
