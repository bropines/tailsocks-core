// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnserver

import (
	"testing"

	"tailscale.com/ipn/ipnauth"
)

// Only Windows refuses the connection. Elsewhere the owner is a UID, no actor
// has a user ID, and readers must still get in: who may write is decided
// later (ipnlocal's OperatorUserID).
func TestCheckOwnerBySystem(t *testing.T) {
	user := &ipnauth.TestActor{Name: "Other", UID: "S-1-5-21-1-2-3-1001"}
	none := &ipnauth.TestActor{Name: "Unix"}
	for _, goos := range []string{"linux", "darwin"} {
		for _, a := range []ipnauth.Actor{user, none} {
			if err := checkOwner("1000", goos, a); err != nil {
				t.Errorf("%s: a reader was refused: %v", goos, err)
			}
		}
	}
	if err := checkOwner("S-1-5-21-1-2-3-1000", "windows", user); err == nil {
		t.Error("windows: another user got in")
	}
	if err := checkOwner("S-1-5-21-1-2-3-1000", "windows", none); err == nil {
		t.Error("windows: a caller without a user ID got in")
	}
	if err := checkOwner("S-1-5-21-1-2-3-1001", "windows", user); err != nil {
		t.Errorf("windows: the owner was refused: %v", err)
	}
	if err := checkOwner("", "windows", user); err != nil {
		t.Errorf("without an owner: %v", err)
	}
}
