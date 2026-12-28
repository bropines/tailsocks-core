// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_syspolicy

package main

import (
	"path/filepath"
	"testing"

	"tailscale.com/tsconst"
)

// Another user can put files in ProgramData, and a policy can also set the
// control server.
func TestSyspolicyFileOnWindows(t *testing.T) {
	programs := t.TempDir()
	t.Setenv("ProgramData", t.TempDir())
	for dir, want := range map[string]string{
		programs: filepath.Join(programs, tsconst.OwnName, "syspolicy.json"), "": "", "programs": "",
	} {
		t.Setenv("ProgramFiles", dir)
		if got := defaultSyspolicyFile("windows"); got != want {
			t.Errorf("with ProgramFiles=%q it is %q, want %q", dir, got, want)
		}
	}
}
