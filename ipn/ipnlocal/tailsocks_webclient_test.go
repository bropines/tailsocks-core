// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"testing"

	"tailscale.com/feature/buildfeatures"
)

// With the preferences that want the web client, a build without it must not
// give it any connection. Run it with and without ts_omit_webclient.
func TestWebClientOnlyIfBuilt(t *testing.T) {
	b := newTestLocalBackend(t)
	if b.ShouldRunWebClient() || b.ShouldExposeRemoteWebClient() {
		t.Fatal("the web client runs, but nobody wants it")
	}
	b.webClientAtomicBool.Store(true)
	b.exposeRemoteWebClientAtomicBool.Store(true)
	if got := b.ShouldRunWebClient(); got != buildfeatures.HasWebClient {
		t.Errorf("ShouldRunWebClient: %v, but it is in this build: %v", got, buildfeatures.HasWebClient)
	}
	if got := b.ShouldExposeRemoteWebClient(); got != buildfeatures.HasWebClient {
		t.Errorf("ShouldExposeRemoteWebClient: %v, but it is in this build: %v", got, buildfeatures.HasWebClient)
	}
}
