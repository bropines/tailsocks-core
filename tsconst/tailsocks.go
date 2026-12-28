// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsconst

import "strings"

// TailSocks: the names that our tailscaled uses on Windows and macOS instead
// of the official client's, so that neither changes what the other one made.

const (
	// OwnName names our service, adapter, pipe, registry keys, firewall rules
	// and folders.
	OwnName = "TailSocks"

	// OwnWintunGUID is the GUID of our Wintun adapter.
	OwnWintunGUID = "{41D98D7B-C65F-455C-A362-07D09FCE08FC}"

	// OwnWintunInterfaceDesc is the description that Wintun gives our adapter:
	// its tunnel type (OwnName) and " Tunnel".
	OwnWintunInterfaceDesc = OwnName + " Tunnel"
)

// IsWintunInterfaceDesc reports whether the description of an adapter is that
// of our tunnel or the official client's. Sockets must be bound to neither.
func IsWintunInterfaceDesc(desc string) bool {
	return strings.Contains(desc, OwnWintunInterfaceDesc) || strings.Contains(desc, WintunInterfaceDesc)
}

// IsOwnInterfaceName reports whether name is our tunnel: "TailSocks" on
// Windows, "tailsocks0" on Linux.
func IsOwnInterfaceName(name string) bool {
	return name == OwnName || strings.HasPrefix(name, "tailsocks")
}

// IsStateDirName reports whether the last part of a path names the state
// folder of a tailscaled: the official one or ours.
func IsStateDirName(base string) bool {
	return strings.EqualFold(base, "tailscale") || strings.EqualFold(base, OwnName)
}
