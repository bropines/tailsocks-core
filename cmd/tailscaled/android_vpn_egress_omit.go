// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && ts_omit_netstack

package main

// Minimal Linux builds have no netstack. A swap requesting transparent
// mode must fail just as it does when no netstack has been attached.
func setAndroidVPNEgress(bool) bool { return false }
