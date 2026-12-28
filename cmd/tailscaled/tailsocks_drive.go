// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_drive

package main

// TailSocks desktop: without root, Taildrive never becomes another user.
//
// Upstream's tailscaled is root on macOS and Linux. For each user with a share
// it starts a file server as that user, at its own start and after each change
// of the shares, and again whenever that ends. It first tries "sudo -n -u",
// and then "su". Without root both fail. Each try is a failed login in the
// system's log, which may tell the administrator or lock the account
// (pam_faillock), and nobody ends what did start when tailscaled ends.
//
// So without root it works as on Windows: it starts nothing, and only asks the
// file server that a program of the user has told it about (LocalAPI,
// drive/fileserver-address). As root, which is how TUN runs, nothing changes.

import (
	"os"

	"tailscale.com/drive"
)

func init() {
	// On Windows, where this is -1, sharing as another user is never possible.
	if os.Geteuid() != 0 {
		drive.DisallowShareAs = true
	}
}
