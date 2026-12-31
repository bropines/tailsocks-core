// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package netns

// SetVPNBypass is a no-op outside Android (where TS_VPN_BYPASS controls the
// root socket protect bit in netns_android.go).
func SetVPNBypass(bool) {}
