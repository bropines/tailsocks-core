// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tshttpproxy

import "tailscale.com/envknob"

// noSystemProxy is TailSocks desktop's setting "don't use the system proxy"
// (F036): with TS_NO_SYSTEM_PROXY=1 the proxy of the system (WinHTTP on
// Windows, the Synology settings on Linux) is not asked. The proxy that the
// layer sets and HTTP_PROXY / HTTPS_PROXY still work.
var noSystemProxy = envknob.RegisterBool("TS_NO_SYSTEM_PROXY")
