// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"

	"tailscale.com/net/tsdial"
	"tailscale.com/tsd"
)

func TestSetTunnelOnly(t *testing.T) {
	for goos, want := range map[string]bool{"darwin": true, "windows": true, "linux": false, "android": false} {
		g := &tsdial.ExitGuard{}
		setTunnelOnly(g, t.Logf, tsd.NewSystem(), goos)
		if g.TunnelOnly != want || (g.OnTunnel != nil) != want {
			t.Errorf("%s: TunnelOnly %v, want %v", goos, g.TunnelOnly, want)
		}
	}
	// Without the service's gate, as for the proxy accounts.
	t.Setenv("TS_EXIT_GUARD", "1")
	t.Setenv("TS_EXIT_GATE", "")
	if g, err := newExitGuard(t.Logf, tsd.NewSystem()); err != nil || g == nil || g.TunnelOnly {
		t.Errorf("without the service: %+v, %v", g, err)
	}
}

func TestLatestError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got []string
		hold := make(chan struct{})
		f := latestError(func(reason string) {
			got = append(got, reason)
			<-hold
		})
		f(nil) // as it was
		synctest.Wait()
		if len(got) != 0 {
			t.Fatalf("reported %q before anything happened", got)
		}
		f(errors.New("one"))
		synctest.Wait()
		// While that is being reported, a dial does not wait, and only the
		// last state counts.
		f(errors.New("two"))
		f(errors.New("three"))
		f(nil)
		close(hold)
		synctest.Wait()
		f(nil)
		f(errors.New("four"))
		f(errors.New("four"))
		synctest.Wait()
		if want := []string{"one", "", "four"}; !slices.Equal(got, want) {
			t.Errorf("reported %q, want %q", got, want)
		}
	})
}
