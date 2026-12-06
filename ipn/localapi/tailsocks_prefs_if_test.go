// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/tailcfg"
)

type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

// withoutIf is a tailscaled that knows no condition: it drops the header and
// with it the answer.
type withoutIf struct{ h http.Handler }

func (o withoutIf) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Header.Del(ipn.PrefsIfHeader)
	o.h.ServeHTTP(w, r)
}

func TestPrefsIfOverLocalAPI(t *testing.T) {
	lb := newTestLocalBackend(t)
	h := handlerForTest(t, &Handler{b: lb, PermitRead: true, PermitWrite: true})
	lc := &local.Client{Transport: handlerTransport{h}, OmitAuth: true}
	ctx := t.Context()
	user := &ipnauth.TestActor{}
	dns := lb.Prefs().CorpDNS()
	dnsIs := &ipn.PrefsIf{Prefs: ipn.MaskedPrefs{Prefs: ipn.Prefs{CorpDNS: dns}, CorpDNSSet: true}}
	lan := func(on bool) *ipn.MaskedPrefs {
		return &ipn.MaskedPrefs{Prefs: ipn.Prefs{ExitNodeAllowLANAccess: on}, ExitNodeAllowLANAccessSet: true}
	}

	p, checked, err := lc.EditPrefsIf(ctx, lan(true), dnsIs)
	if err != nil || !checked || !p.ExitNodeAllowLANAccess {
		t.Fatalf("the condition holds: %v, checked %t, prefs %v", err, checked, p.Pretty())
	}

	if _, err := lb.EditPrefsAs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{CorpDNS: !dns}, CorpDNSSet: true}, user); err != nil {
		t.Fatal(err)
	}
	_, checked, err = lc.EditPrefsIf(ctx, lan(false), dnsIs)
	if !errors.Is(err, ipn.ErrPrefsChanged) || !checked {
		t.Fatalf("the condition does not hold: %v, checked %t", err, checked)
	}
	if !lb.Prefs().ExitNodeAllowLANAccess() {
		t.Fatal("a refused edit was made")
	}

	// The raw answer: 412, and that the condition was checked.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("PATCH", "/localapi/v0/prefs", strings.NewReader("{}"))
	req.Header.Set(ipn.PrefsIfHeader, `{"Profile":"another"}`)
	h.servePrefs(rec, req)
	if rec.Code != http.StatusPreconditionFailed || rec.Header().Get(ipn.PrefsIfAnswer) != "checked" {
		t.Fatalf("status %d, answer header %q", rec.Code, rec.Header().Get(ipn.PrefsIfAnswer))
	}

	if _, err := lb.EditPrefsAs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{ExitNodeID: "foo"}, ExitNodeIDSet: true}, user); err != nil {
		t.Fatal(err)
	}
	exitIs := func(id tailcfg.StableNodeID) *ipn.PrefsIf {
		return &ipn.PrefsIf{Prefs: ipn.MaskedPrefs{Prefs: ipn.Prefs{ExitNodeID: id}, ExitNodeIDSet: true}}
	}
	if _, checked, err := lc.SetUseExitNodeIf(ctx, false, exitIs("bar")); !errors.Is(err, ipn.ErrPrefsChanged) || !checked {
		t.Fatalf("exit node: the condition does not hold: %v, checked %t", err, checked)
	}
	if lb.Prefs().ExitNodeID() != "foo" {
		t.Fatal("a refused change of the exit node was made")
	}

	// An old tailscaled makes the edit anyway, and the client sees that.
	old := &local.Client{Transport: handlerTransport{withoutIf{h}}, OmitAuth: true}
	p, checked, err = old.EditPrefsIf(ctx, lan(false), dnsIs)
	if err != nil || checked || p.ExitNodeAllowLANAccess {
		t.Fatalf("old tailscaled: %v, checked %t, prefs %v", err, checked, p.Pretty())
	}
}
