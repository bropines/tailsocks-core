// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import (
	"fmt"
	"slices"
	"testing"
)

// The gate hears every SetPrefs before the guard itself changes: a service
// behind it must have blocked before an exit node counts as selected.
func TestExitGuardGate(t *testing.T) {
	var calls []string
	g := &ExitGuard{}
	g.Gate = func(selected, allowLAN bool) {
		calls = append(calls, fmt.Sprintf("selected=%v lan=%v, the guard still has %v", selected, allowLAN, g.state.Load()))
	}
	g.SetPrefs(false, false) // the prefs were loaded
	g.SetPrefs(true, false)
	g.SetPrefs(true, true)
	g.SetPrefs(false, false)
	g.ExpectExitNode() // the app will hand one over
	g.SetPrefs(false, true)
	g.PrefsEdited(false)
	g.SetPrefs(false, false)
	want := []string{
		fmt.Sprintf("selected=false lan=false, the guard still has %v", exitUnknown),
		fmt.Sprintf("selected=true lan=false, the guard still has %v", exitNone),
		fmt.Sprintf("selected=true lan=true, the guard still has %v", exitSelected),
		fmt.Sprintf("selected=false lan=false, the guard still has %v", exitSelected),
		fmt.Sprintf("selected=true lan=true, the guard still has %v", exitNone),
		fmt.Sprintf("selected=false lan=false, the guard still has %v", exitNone),
	}
	if !slices.Equal(calls, want) {
		t.Errorf("the gate heard:\n%q\nwant:\n%q", calls, want)
	}
	var none *ExitGuard
	none.SetPrefs(true, true) // the switch is off
}
