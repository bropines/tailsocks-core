// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

// TailSocks desktop: who may change this node through LocalAPI when tailscaled
// runs as a system service with TUN.
//
// Upstream lets root and the "operator" write. The operator is a user name in
// the profile's prefs, so each profile has its own, any writer can name
// another user, and a new profile has none: the person who turned TUN on
// could not even log in. Here the service that starts tailscaled names the
// one user who may write, in TS_LOCALAPI_OWNER as a number (UID), and the
// profile's operator does not count at all.
//
// The owner gets what upstream gives an operator and no more: tailscaled
// still asks for an administrator where a request would use its own rights,
// such as serving a file or a Unix socket (localapi/serve.go, debug.go), and
// that check wants root or "sudo tailscale" as before. Nothing forwards
// requests for the owner, so every check sees the real caller.
//
// A value that is not a UID names nobody: then only root may write.
//
// On Windows the value is a SID, and everyone but its user and the system is
// refused when they connect (ipnserver/tailsocks_owner.go has the table of
// who may do what on each system). There this file names nobody, which
// changes nothing: Windows has no operator.

import (
	"os"
	"strconv"
)

// localAPIOwner returns the UID that may write, and whether the service has
// named one at all.
func localAPIOwner() (uid string, set bool) {
	return parseLocalAPIOwner(os.Getenv("TS_LOCALAPI_OWNER"))
}

func parseLocalAPIOwner(v string) (uid string, set bool) {
	if v == "" {
		return "", false
	}
	// 4294967295 is -1, which the kernel uses for "no user".
	if n, err := strconv.ParseUint(v, 10, 32); err != nil || n == 1<<32-1 || strconv.FormatUint(n, 10) != v {
		return "", true
	}
	return v, true
}
