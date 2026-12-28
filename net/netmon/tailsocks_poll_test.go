// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows && !darwin

package netmon

import (
	"testing"
	"time"
)

func TestAndroidPollInterval(t *testing.T) {
	for input, want := range map[string]int{"": 10, "10": 10, "0": 10, "-1": 10, "bad": 10, "30": 30, "60": 60, "120": 10} {
		if got := androidPollInterval(input); got != time.Duration(want)*time.Minute {
			t.Errorf("%q: got %s, want %d minutes", input, got, want)
		}
	}
}

func TestGatewayOnlyChange(t *testing.T) {
	old := &State{DefaultRouteInterface: "wlan0", defaultGateway: "192.168.1.1"}
	for _, gw := range []string{"192.168.1.1", "192.168.1.254", ""} {
		next := &State{DefaultRouteInterface: "wlan0", defaultGateway: gw}
		changed := gw != old.defaultGateway
		delta, err := NewChangeDelta(old, next, 0, true)
		if err != nil {
			t.Fatal(err)
		}
		if old.Equal(next) == changed || delta.RebindLikelyRequired != changed || delta.DefaultInterfaceChanged {
			t.Errorf("gateway %q: equal=%v delta=%+v", gw, old.Equal(next), delta)
		}
	}
}
