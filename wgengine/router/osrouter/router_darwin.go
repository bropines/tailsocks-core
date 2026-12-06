// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package osrouter

import (
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/router"
)

func init() {
	router.HookNewUserspaceRouter.Set(func(opts router.NewOpts) (router.Router, error) {
		r, err := newUserspaceBSDRouter(opts.Logf, opts.Tun, opts.NetMon, opts.Health)
		if err != nil {
			return nil, err
		}
		// D3: see exitroutes_darwin.go.
		x := &exitRoutes{
			logf:    opts.Logf,
			health:  opts.Health,
			os:      darwinRT{},
			marker:  &routeMarker{path: exitRoutesMarkerPath},
			tunName: r.tunname,
			watch:   true,
		}
		r.setExitRoutes, r.ownsRoute, r.closeExitRoutes = x.set, x.ownsRoute, x.close
		return r, nil
	})
	router.HookCleanUp.Set(func(logf logger.Logf, _ *netmon.Monitor, _ string) {
		cleanUpExitRoutes(logf, darwinRT{}, exitRoutesMarkerPath)
	})
}
