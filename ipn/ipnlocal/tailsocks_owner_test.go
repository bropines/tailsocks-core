// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"os/user"
	"testing"

	"tailscale.com/ipn"
)

func TestParseLocalAPIOwner(t *testing.T) {
	for _, c := range []struct {
		in, uid string
		set     bool
	}{
		{"", "", false},
		{"1000", "1000", true},
		{"0", "0", true},
		{"4294967294", "4294967294", true},
		// These name nobody, so that only root may write.
		{"4294967295", "", true},
		{"4294967296", "", true},
		{"-1", "", true},
		{"01000", "", true},
		{"+5", "", true},
		{" 1000", "", true},
		{"ann", "", true},
		{"1000,1001", "", true},
	} {
		if uid, set := parseLocalAPIOwner(c.in); uid != c.uid || set != c.set {
			t.Errorf("%q: %q, %v; want %q, %v", c.in, uid, set, c.uid, c.set)
		}
	}
}

// The owner that the service names is the operator, and the one that a
// profile names is not: a writer cannot hand the node to another user, and a
// new profile is not closed to its owner.
func TestLocalAPIOwnerReplacesTheOperator(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	b := newTestLocalBackend(t)
	operator := func(name string) {
		t.Helper()
		if _, err := b.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{OperatorUser: name}, OperatorUserSet: true}); err != nil {
			t.Fatal(err)
		}
	}

	if got := b.OperatorUserID(); got != "" {
		t.Errorf("without an owner or an operator: %q", got)
	}
	operator(me.Username)
	if got := b.OperatorUserID(); got != me.Uid {
		t.Errorf("upstream's operator: %q, want %q", got, me.Uid)
	}

	t.Setenv("TS_LOCALAPI_OWNER", "4000001")
	if got := b.OperatorUserID(); got != "4000001" {
		t.Errorf("with an owner the profile's operator counts: %q", got)
	}
	operator("")
	if got := b.OperatorUserID(); got != "4000001" {
		t.Errorf("a profile without an operator has no owner: %q", got)
	}
	operator(me.Username)
	t.Setenv("TS_LOCALAPI_OWNER", "someone")
	if got := b.OperatorUserID(); got != "" {
		t.Errorf("a wrong owner let the profile's operator in: %q", got)
	}
}
