// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin || linux

package ipnauth

import (
	"errors"
	"testing"
)

type tailsocksCreds string

func (c tailsocksCreds) UserID() (string, bool) { return string(c), true }
func (c tailsocksCreds) PID() (int, bool)       { return 0, false }

// With an owner of TUN, a member of the group of administrators who is not
// root is a reader like any other user. The owner and root still write.
func TestOwnerNotAdminGroup(t *testing.T) {
	old := lookupAdmin
	defer func() { lookupAdmin = old }()
	asked := 0
	lookupAdmin = func(string) (bool, error) {
		asked++
		return true, nil
	}
	const admin, owner = "4000001", "4000002" // neither is this test's user
	readOnly := func(uid, operator string) bool {
		ci := &ConnIdentity{notWindows: true, isUnixSock: true, creds: tailsocksCreds(uid)}
		return ci.IsReadonlyConn(operator, t.Logf)
	}

	// CONTROL: upstream lets the member of the group write.
	if readOnly(admin, "") || asked != 1 {
		t.Fatalf("control: without an owner the administrator must write, and the group must be asked (%d times)", asked)
	}

	t.Setenv("TS_LOCALAPI_OWNER", owner)
	asked = 0
	if !readOnly(admin, owner) {
		t.Error("a member of the group of administrators may write, though TUN has an owner")
	}
	if asked != 0 {
		t.Error("the group was asked though TUN has an owner")
	}
	if readOnly(owner, owner) {
		t.Error("the owner may not write")
	}
	if readOnly("0", owner) {
		t.Error("root may not write")
	}
	// An owner that names nobody (ipnlocal gives "" then) lets only root write.
	t.Setenv("TS_LOCALAPI_OWNER", "someone")
	if !readOnly(admin, "") || readOnly("0", "") {
		t.Error("with an owner that names nobody, only root may write")
	}

	// A failed look at the group still means read-only without an owner.
	t.Setenv("TS_LOCALAPI_OWNER", "")
	lookupAdmin = func(string) (bool, error) { return false, errors.New("no such user") }
	if !readOnly(admin, "") {
		t.Error("an unknown user may write")
	}
}
