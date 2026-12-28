// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsconst

import (
	"os"
	"path/filepath"
)

// AdminFile is where an administrator of a Windows computer puts a file that
// tailscaled reads, or "" if that is not known. TailSocks Desktop: it is in
// Program Files, where other users can change nothing. Every user may make
// folders in ProgramData, and in proxy mode nothing makes or protects
// TailSocks's own one there. So another user could put a file there that
// changes the tailscaled of this one, such as its control server or the exit
// node kill switch.
func AdminFile(name string) string {
	dir := os.Getenv("ProgramFiles")
	if !filepath.IsAbs(dir) {
		return "" // not something in the current folder
	}
	return filepath.Join(dir, OwnName, name)
}
