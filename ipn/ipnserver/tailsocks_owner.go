// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnserver

import (
	"fmt"

	"tailscale.com/ipn/ipnauth"
)

// TailSocks desktop: the owner of TUN.
//
// The TailSocks TUN service starts tailscaled with ownerEnv set to the one
// user who may turn TUN on: a SID on Windows, a UID elsewhere. Without the
// variable, as in a proxy account's tailscaled, nothing changes. With it:
//
//	                         Windows                    Linux
//	the owner                everything                 what upstream gives an
//	                                                    operator (read, write)
//	the system's own account everything (LocalSystem)   everything (root)
//	an administrator         nothing, like any user:    sudo makes them root;
//	                         must become the owner      without it, like any user
//	any other user           nothing                    read only, as upstream
//
// The two systems differ because upstream does. On Windows everyone who may
// connect may read and write, and the first one to connect becomes the user
// of the node: with TUN that is every user's way to send the whole computer's
// traffic through a tailnet of their own. So there the connection itself is
// refused, here, for every request, by the SID in the token of the
// connection. Elsewhere upstream already tells readers from writers by the
// UID of the socket's peer, and only who the one non-root writer is must not
// come from a profile: see ipnlocal/tailsocks_owner.go.
//
// On no system does the owner get the service's own rights: what needs an
// administrator upstream, such as serving a file, still does.
const ownerEnv = "TS_LOCALAPI_OWNER"

// checkOwner returns an error unless a may connect to a tailscaled that
// belongs to owner on the system goos. No owner lets everyone on to
// upstream's own checks, and so does every system but Windows. An actor
// without a user ID is not the owner.
func checkOwner(owner, goos string, a ipnauth.Actor) error {
	if owner == "" || goos != "windows" || a.IsLocalSystem() {
		return nil
	}
	if id := string(a.UserID()); id != "" && id == owner {
		return nil
	}
	return fmt.Errorf("TUN on this computer belongs to the user %s, and only that user's programs may use it; an administrator can hand it over", owner)
}
