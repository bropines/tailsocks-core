// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

// TailSocks desktop: a proxy must not clean up after TUN on macOS.
//
// Upstream cleans up the system's DNS and routes at every start, "in case
// tailscaled crashed". Since patch 80 every tailscaled of ours uses the same
// names for them, the proxy accounts too. A tailscaled with userspace
// networking never sets any of this, so its cleanup can only remove what the
// tailscaled of the TUN service has set: the resolver in the system's dynamic
// store and the files in /etc/resolver. With an exit node the system would
// then ask the network's own DNS server, around the exit node. An ordinary
// user's process has no right to remove them, but one started by root has,
// and nothing would show it.
//
// So on macOS a start with userspace networking leaves both alone. An
// explicit --cleanup still does all of it, and so does every start with TUN.
// Windows has the same rule in cleanup_rules.go. Linux is as upstream.

// skipStartCleanUp reports whether this start must not clean up DNS and
// routes.
func skipStartCleanUp(goos, tun string, cleanUpAsked bool) bool {
	return goos == "darwin" && tun == "userspace-networking" && !cleanUpAsked
}
