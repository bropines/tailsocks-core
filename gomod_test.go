// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailscaleroot

import (
	"os"
	"testing"

	"golang.org/x/mod/modfile"
)

func TestGoMod(t *testing.T) {
	goMod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	f, err := modfile.Parse("go.mod", goMod, nil)
	if err != nil {
		t.Fatal(err)
	}
	// TailSocks ships the aligned arena in third_party/wf. Refuse any
	// other replacement, including a developer's local checkout.
	if len(f.Replace) != 1 {
		t.Fatalf("want exactly the local wf replacement, got %d replacements", len(f.Replace))
	}
	r := f.Replace[0]
	if r.Old.Path != "github.com/tailscale/wf" || r.New.Path != "./third_party/wf" ||
		r.Old.Version != "" || r.New.Version != "" {
		t.Errorf("unexpected go.mod replacement: %v => %v", r.Old, r.New)
	}
}
