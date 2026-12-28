// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package local

import (
	"context"
	"net"
	"strings"

	"tailscale.com/paths"
	"tailscale.com/safesocket"
)

// connectFor returns how to connect to the socket sock on goos.
//
// TailSocks desktop: on Windows, any user may create a named pipe outside
// the administrators' protected prefix, also with the name of the pipe of a
// tailscaled that a user runs for themselves while it does not run (such as
// `tailscale --socket` for a proxy account). The other user would then get
// what is sent, an auth key on login too. So such a pipe must be the current
// user's alone, which tailscaled's ListenCurrentUser gives. Names are not
// case-sensitive in Windows.
func connectFor(goos, sock string) func(context.Context, string) (net.Conn, error) {
	if goos == "windows" && !strings.HasPrefix(strings.ToLower(sock), strings.ToLower(paths.WindowsProtectedPipePrefix)) {
		return safesocket.ConnectCurrentUserContext
	}
	return safesocket.ConnectContext
}
