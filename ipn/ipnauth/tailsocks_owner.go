// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnauth

import "os"

// TailSocks desktop: the owner of TUN on macOS.
//
// The TUN service starts tailscaled with TS_LOCALAPI_OWNER set to the UID of
// the one user who may turn TUN on (ipnlocal/tailsocks_owner.go). On macOS
// upstream also lets every member of the group "admin" write, though such a
// user has shown no password: any program that they run could then send the
// whole computer's traffic through another tailnet. With an owner, membership
// in a group gives nothing:
//
//	the owner                what upstream gives an operator (read, write)
//	root, also through sudo  everything
//	a member of "admin"      read only, like any other user
//	any other user           read only, as upstream
//
// Without the variable, as in a proxy account's tailscaled, nothing changes.

// lookupAdmin is isLocalAdmin. Tests replace it.
var lookupAdmin = isLocalAdmin

// adminWithoutProof reports whether the user may write only because of a group
// that they are in.
func adminWithoutProof(uid string) (bool, error) {
	if os.Getenv("TS_LOCALAPI_OWNER") != "" {
		return false, nil
	}
	return lookupAdmin(uid)
}
