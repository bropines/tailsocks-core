// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipn

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"tailscale.com/types/opt"
)

func TestPrefsIfCheck(t *testing.T) {
	now := &Prefs{
		CorpDNS:         true,
		ExitNodeID:      "n1",
		AdvertiseRoutes: nil,
		AutoUpdate:      AutoUpdatePrefs{Check: true, Apply: opt.NewBool(false)},
	}
	tests := []struct {
		name   string
		cond   *PrefsIf
		differ string // "" holds
	}{
		{"nil", nil, ""},
		{"empty", &PrefsIf{}, ""},
		{"same", &PrefsIf{Profile: "p", Node: "self", Prefs: MaskedPrefs{
			Prefs: Prefs{CorpDNS: true, ExitNodeID: "n1"}, CorpDNSSet: true, ExitNodeIDSet: true}}, ""},
		{"unmasked fields are not compared", &PrefsIf{Prefs: MaskedPrefs{Prefs: Prefs{CorpDNS: false, RouteAll: true}}}, ""},
		{"no list is an empty list", &PrefsIf{Prefs: MaskedPrefs{
			Prefs: Prefs{AdvertiseRoutes: []netip.Prefix{}}, AdvertiseRoutesSet: true}}, ""},
		{"value", &PrefsIf{Prefs: MaskedPrefs{Prefs: Prefs{CorpDNS: false}, CorpDNSSet: true}}, "CorpDNS"},
		{"list", &PrefsIf{Prefs: MaskedPrefs{
			Prefs: Prefs{AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}, AdvertiseRoutesSet: true}}, "AdvertiseRoutes"},
		{"nested", &PrefsIf{Prefs: MaskedPrefs{
			Prefs: Prefs{AutoUpdate: AutoUpdatePrefs{Check: false}}, AutoUpdateSet: AutoUpdatePrefsMask{CheckSet: true}}}, "AutoUpdate.Check"},
		{"profile", &PrefsIf{Profile: "other"}, "profile"},
		{"node", &PrefsIf{Node: "other"}, "node"},
		{"all are named", &PrefsIf{Profile: "other", Prefs: MaskedPrefs{
			Prefs: Prefs{ExitNodeID: "n2"}, ExitNodeIDSet: true, CorpDNSSet: true}}, "CorpDNS, ExitNodeID, profile"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cond.Check("p", "self", now.View())
			if tt.differ == "" {
				if err != nil {
					t.Fatalf("Check: %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrPrefsChanged) || !strings.HasSuffix(err.Error(), "("+tt.differ+")") {
				t.Fatalf("Check: %v, want ErrPrefsChanged naming %q", err, tt.differ)
			}
		})
	}
}
