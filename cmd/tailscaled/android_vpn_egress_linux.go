// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !ts_omit_netstack

package main

// setAndroidVPNEgress switches transparent mode for the device about to be
// swapped in. False when no netstack is attached.
func setAndroidVPNEgress(on bool) bool {
	ns := androidVPNNetstack.Load()
	if ns == nil {
		return false
	}
	ns.SetLocalEgress(on)
	return true
}
