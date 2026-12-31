// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"tailscale.com/ipn/localapi"
	"tailscale.com/net/tsdial"
	"tailscale.com/tsd"
)

func TestServeTailsocksRuntime(t *testing.T) {
	t.Cleanup(func() {
		runtimeProxyAuth.Store(nil)
	})

	t.Run("forbidden without write permission", func(t *testing.T) {
		h := &localapi.Handler{PermitWrite: false}
		req := httptest.NewRequest(http.MethodPost, "/localapi/v0/tailsocks-runtime", bytes.NewBufferString(`{}`))
		rec := httptest.NewRecorder()
		serveTailsocksRuntime(h, rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})

	t.Run("method not allowed on GET", func(t *testing.T) {
		h := &localapi.Handler{PermitWrite: true}
		req := httptest.NewRequest(http.MethodGet, "/localapi/v0/tailsocks-runtime", nil)
		rec := httptest.NewRecorder()
		serveTailsocksRuntime(h, rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", rec.Code)
		}
	})

	t.Run("updates proxy auth dynamically", func(t *testing.T) {
		h := &localapi.Handler{PermitWrite: true}
		body := `{"proxyUser":"alice","proxyPass":"s3cr3t","httpAuth":true,"dnsRescue":false,"dnsFallbacks":"9.9.9.9:53"}`
		req := httptest.NewRequest(http.MethodPost, "/localapi/v0/tailsocks-runtime", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		serveTailsocksRuntime(h, rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		u, p := socksProxyCredentials()
		if u != "alice" || p != "s3cr3t" {
			t.Fatalf("socks creds = (%q, %q), want (alice, s3cr3t)", u, p)
		}
		hu, hp := httpProxyCredentials()
		if hu != "alice" || hp != "s3cr3t" {
			t.Fatalf("http creds = (%q, %q), want (alice, s3cr3t)", hu, hp)
		}

		// Disable HTTP auth without restarting or clearing SOCKS credentials.
		req2 := httptest.NewRequest(http.MethodPost, "/localapi/v0/tailsocks-runtime", bytes.NewBufferString(`{"httpAuth":false}`))
		rec2 := httptest.NewRecorder()
		serveTailsocksRuntime(h, rec2, req2)
		if rec2.Code != http.StatusOK {
			t.Fatalf("status2 = %d, body = %s", rec2.Code, rec2.Body.String())
		}
		if hu2, hp2 := httpProxyCredentials(); hu2 != "" || hp2 != "" {
			t.Fatalf("http creds after disable = (%q, %q), want empty", hu2, hp2)
		}
		if u2, p2 := socksProxyCredentials(); u2 != "alice" || p2 != "s3cr3t" {
			t.Fatalf("socks creds changed unexpectedly: (%q, %q)", u2, p2)
		}
	})

	t.Run("rejects colon in username when httpAuth is enabled", func(t *testing.T) {
		h := &localapi.Handler{PermitWrite: true}
		req := httptest.NewRequest(http.MethodPost, "/localapi/v0/tailsocks-runtime", bytes.NewBufferString(`{"proxyUser":"a:b","proxyPass":"x","httpAuth":true}`))
		rec := httptest.NewRecorder()
		serveTailsocksRuntime(h, rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("toggles and reconfigures ExitGuard at runtime", func(t *testing.T) {
		t.Cleanup(func() { runtimeExitGuard.Store(nil) })

		t.Setenv("TS_EXIT_GUARD", "0")
		t.Setenv("TS_EXIT_GUARD_ALLOW", "")
		t.Setenv("TS_EXIT_GUARD_DNS", "0")
		t.Setenv("TS_EXIT_GUARD_CGNAT", "0")
		t.Setenv("TS_DNS_FALLBACK", "1.1.1.1:53")

		g, err := newExitGuard(t.Logf, tsd.NewSystem())
		if err != nil {
			t.Fatalf("newExitGuard: %v", err)
		}
		if g == nil || g.Enabled() {
			t.Fatalf("expected non-nil disabled guard, got %+v", g)
		}
		var stateEvents []bool
		g.OnState = func() { stateEvents = append(stateEvents, g.Enforcing()) }
		g.SetRoutes(func(netip.Addr) bool { return false }, func() bool { return false })
		g.SetPublicName(func(name string) bool { return name == "example.com" })
		g.SetTailnet(func(netip.Addr) (bool, bool) { return false, true })
		g.SetPrefs(true, false) // exit node selected while guard is off
		if g.Enforcing() {
			t.Fatal("disabled guard must not enforce")
		}
		if len(stateEvents) != 0 {
			t.Fatalf("OnState fired while disabled: %v", stateEvents)
		}
		publicIP := netip.MustParseAddr("203.0.113.10")
		if err := g.CheckDial(publicIP); err != nil {
			t.Fatalf("disabled CheckDial = %v, want nil", err)
		}
		runtimeExitGuard.Store(g)

		h := &localapi.Handler{PermitWrite: true}
		post := func(body string) *httptest.ResponseRecorder {
			t.Helper()
			req := httptest.NewRequest(http.MethodPost, "/localapi/v0/tailsocks-runtime", bytes.NewBufferString(body))
			rec := httptest.NewRecorder()
			serveTailsocksRuntime(h, rec, req)
			return rec
		}

		// Enable guard and configure allowlist, CGNAT, DNS, and resolvers in one call.
		rec := post(`{"exitGuard":true,"exitGuardDNS":true,"exitGuardCGNAT":true,"exitGuardAllow":"192.0.2.0/24","dnsFallbacks":"8.8.8.8,100.100.100.100,9.9.9.9:5353"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("enable status = %d, body = %s", rec.Code, rec.Body.String())
		}
		if !g.Enabled() || !g.Enforcing() {
			t.Fatal("expected guard to be enabled and enforcing")
		}
		if err := g.CheckDial(publicIP); err == nil {
			t.Fatal("public IP allowed while enforcing")
		}
		if err := g.CheckDial(netip.MustParseAddr("192.0.2.42")); err != nil {
			t.Fatalf("allowlisted IP blocked: %v", err)
		}
		if err := g.CheckDial(netip.MustParseAddr("100.64.0.9")); err != nil {
			t.Fatalf("CGNAT IP blocked with exitGuardCGNAT=true: %v", err)
		}
		if !g.MayAskDirectly("example.com") {
			t.Fatal("MayAskDirectly = false, want true")
		}
		wantResolvers := []netip.AddrPort{
			netip.MustParseAddrPort("8.8.8.8:53"),
			netip.MustParseAddrPort("9.9.9.9:5353"),
		}
		if got := g.DirectResolvers(); !slices.Equal(got, wantResolvers) {
			t.Fatalf("DirectResolvers = %v, want %v", got, wantResolvers)
		}

		// Invalid exitGuardAllow returns 400 and leaves prior state intact.
		rec = post(`{"exitGuardAllow":"not-a-cidr","exitGuard":false}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid allow status = %d, want 400", rec.Code)
		}
		if !g.Enabled() || !g.Enforcing() {
			t.Fatal("invalid update must not disable guard")
		}
		if err := g.CheckDial(netip.MustParseAddr("192.0.2.42")); err != nil {
			t.Fatalf("invalid update altered allowlist: %v", err)
		}

		// Updating DNSFallbacks alone updates ExitGuard resolvers too.
		rec = post(`{"dnsFallbacks":"1.0.0.1:53"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("dnsFallbacks status = %d, body = %s", rec.Code, rec.Body.String())
		}
		if got, want := g.DirectResolvers(), []netip.AddrPort{netip.MustParseAddrPort("1.0.0.1:53")}; !slices.Equal(got, want) {
			t.Fatalf("DirectResolvers after dnsFallbacks update = %v, want %v", got, want)
		}

		// Tightening allowlist closes tracked direct connections immediately.
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		tracked, err := g.Track(a, netip.MustParseAddr("192.0.2.42"))
		if err != nil {
			t.Fatalf("Track allowlisted IP: %v", err)
		}
		t.Cleanup(func() { tracked.Close() })
		rec = post(`{"exitGuardAllow":""}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("clear allow status = %d, body = %s", rec.Code, rec.Body.String())
		}
		if _, err := b.Read(make([]byte, 1)); err == nil {
			t.Fatal("expected tracked direct connection to be closed after removing from allowlist")
		}

		// Disabling guard turns it back into a no-op and triggers OnState.
		rec = post(`{"exitGuard":false}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("disable status = %d, body = %s", rec.Code, rec.Body.String())
		}
		if g.Enabled() || g.Enforcing() {
			t.Fatal("expected guard to be disabled and not enforcing")
		}
		if err := g.CheckDial(publicIP); err != nil {
			t.Fatalf("CheckDial after disable = %v, want nil", err)
		}
		if g.MayAskDirectly("example.com") {
			t.Fatal("MayAskDirectly should be false when disabled")
		}
		if want := []bool{true, false}; !slices.Equal(stateEvents, want) {
			t.Fatalf("OnState events = %v, want %v", stateEvents, want)
		}
	})

	t.Run("ExitGuard SetEnabled closes previously tracked connections", func(t *testing.T) {
		var closes int
		g := &tsdial.ExitGuard{OnClose: func(n int) { closes += n }}
		g.SetPrefs(false, false)
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		c, err := g.Track(a, netip.MustParseAddr("203.0.113.5"))
		if err != nil {
			t.Fatalf("Track: %v", err)
		}
		t.Cleanup(func() { c.Close() })
		g.SetEnabled(false)
		g.SetPrefs(true, false)
		g.SetEnabled(true)
		if closes != 1 {
			t.Fatalf("closes = %d, want 1", closes)
		}
		if _, err := b.Read(make([]byte, 1)); err == nil {
			t.Fatal("expected tracked connection to be closed on SetEnabled(true)")
		}
	})
}
