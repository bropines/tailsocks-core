// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/json"
	"net/http"
	"net/netip"

	"tailscale.com/ipn/localapi"
	"tailscale.com/net/dns"
	"tailscale.com/net/dns/resolver"
	"tailscale.com/net/exitallow"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsdial"
)

func init() {
	localapi.Register("tailsocks-runtime", serveTailsocksRuntime)
}

// tailsocksRuntimeUpdate is the JSON body accepted by
// POST /localapi/v0/tailsocks-runtime. Every field is optional so callers can
// update only what changed without restarting tailscaled.
type tailsocksRuntimeUpdate struct {
	DNSRescue      *bool   `json:"dnsRescue,omitempty"`
	DNSFallbacks   *string `json:"dnsFallbacks,omitempty"`
	VPNBypass      *bool   `json:"vpnBypass,omitempty"`
	ProxyUser      *string `json:"proxyUser,omitempty"`
	ProxyPass      *string `json:"proxyPass,omitempty"`
	HTTPAuth       *bool   `json:"httpAuth,omitempty"`
	ExitGuard      *bool   `json:"exitGuard,omitempty"`
	ExitGuardDNS   *bool   `json:"exitGuardDNS,omitempty"`
	ExitGuardCGNAT *bool   `json:"exitGuardCGNAT,omitempty"`
	ExitGuardAllow *string `json:"exitGuardAllow,omitempty"`
}

func serveTailsocksRuntime(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	if !h.PermitWrite {
		http.Error(w, "runtime update access denied", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req tailsocksRuntimeUpdate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Validate all fallible fields before mutating any live state.
	var parsedAllow []netip.Prefix
	if req.ExitGuardAllow != nil {
		var err error
		parsedAllow, err = exitallow.Parse(*req.ExitGuardAllow)
		if err != nil {
			http.Error(w, "invalid exitGuardAllow: "+err.Error(), http.StatusBadRequest)
			return
		}
	}

	if req.ProxyUser != nil || req.ProxyPass != nil || req.HTTPAuth != nil {
		user, pass, httpAuth := currentProxyAuth()
		if req.ProxyUser != nil {
			user = *req.ProxyUser
		}
		if req.ProxyPass != nil {
			pass = *req.ProxyPass
		}
		if req.HTTPAuth != nil {
			httpAuth = *req.HTTPAuth
		}
		if err := setRuntimeProxyAuth(user, pass, httpAuth); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	if req.DNSRescue != nil {
		resolver.SetDNSRescue(*req.DNSRescue)
	}
	if req.DNSFallbacks != nil {
		resolver.SetDNSFallbacks(*req.DNSFallbacks)
		dns.SetFallbackDNS(*req.DNSFallbacks)
	}
	if req.VPNBypass != nil {
		netns.SetVPNBypass(*req.VPNBypass)
	}

	if g := runtimeExitGuard.Load(); g != nil {
		if req.ExitGuardAllow != nil || req.ExitGuardDNS != nil || req.ExitGuardCGNAT != nil || req.DNSFallbacks != nil {
			g.UpdateConfig(func(c *tsdial.ExitGuardConfig) {
				if req.ExitGuardAllow != nil {
					c.Allow = parsedAllow
				}
				if req.ExitGuardDNS != nil {
					c.DirectDNS = *req.ExitGuardDNS
				}
				if req.ExitGuardCGNAT != nil {
					c.AllowCGNAT = *req.ExitGuardCGNAT
				}
				if req.DNSFallbacks != nil {
					c.Resolvers = exitGuardResolvers(*req.DNSFallbacks)
				}
			})
		}
		if req.ExitGuard != nil {
			g.SetEnabled(*req.ExitGuard)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}
