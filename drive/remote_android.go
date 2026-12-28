// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build android

package drive

func doAllowShareAs() bool {
	// Android does not support running commands as different users (su/sudo)
	// inside the app sandbox, so we force doAllowShareAs to return false.
	// This makes Tailscale use the single file server instance directly.
	return false
}
