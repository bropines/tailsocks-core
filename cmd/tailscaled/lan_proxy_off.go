// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import "runtime"

// lanProxyOff turns the desktop's proxies for the local network off on Android
// (lan_proxy.go, lan_host.go). There the app opens the proxies at the address
// it passes in the flags, 0.0.0.0 included, and decides itself who may use
// them (the reach policy of android_loopback.go, the app's own setting for the
// local network): no listener is refused for its address, no client is taken
// for one of the local network, and no host port is closed.
var lanProxyOff = runtime.GOOS == "android" // a var for the tests
