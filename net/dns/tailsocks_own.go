// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

// TailSocks (patch 42-own-dns): what tsdial needs to
// look up a proxy's names with this resolver, see net/tsdial/own_dns.go.

import (
	"slices"

	"tailscale.com/types/dnstype"
	"tailscale.com/util/dnsname"
)

// SearchDomains returns the search domains of the configuration last set, in
// the tailnet's order.
func (m *Manager) SearchDomains() []dnsname.FQDN {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.config == nil {
		return nil
	}
	return slices.Clone(m.config.SearchDomains)
}

// HasUpstream reports whether a DNS server would be asked for name.
func (m *Manager) HasUpstream(name dnsname.FQDN) bool {
	return len(m.resolver.GetUpstreamResolvers(name)) > 0
}

// TailnetName reports whether name belongs to the tailnet: it is one of its
// records, or under one of its domains or split DNS routes. Such a name is
// never sent to another DNS server than the tailnet chose.
func (m *Manager) TailnetName(name dnsname.FQDN) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.config == nil {
		return false
	}
	if _, ok := m.config.Hosts[name]; ok {
		return true
	}
	for suffix := range m.config.Routes {
		if suffix != "." && suffix.Contains(name) {
			return true
		}
	}
	return false
}

// catchAllInNetstack gives quad-100 a route for every other name when no
// system resolver takes them: in userspace-networking mode (the noop
// configurator) the proxies' names go to it, and so do the questions of
// programs behind them. Upstream left those configurations to the system.
// defaults may be empty: then the base configuration's servers are used,
// those of TS_DNS_FALLBACK, if any.
func (m *Manager) catchAllInNetstack(routes map[dnsname.FQDN][]*dnstype.Resolver, defaults []*dnstype.Resolver) map[dnsname.FQDN][]*dnstype.Resolver {
	if !isNoopManager(m.os) {
		return nil
	}
	if len(defaults) == 0 {
		base, err := m.os.GetBaseConfig()
		if err != nil {
			return nil
		}
		defaults = underlyingResolvers(base)
	}
	if len(defaults) == 0 {
		return nil
	}
	routes["."] = defaults
	return routes
}
