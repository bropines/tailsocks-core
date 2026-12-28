// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netmon

import (
	"strings"
	"testing"
)

// TestStateHasNoProxyPassword checks the texts that go into the log: String
// at each start, and InterfaceDiff after a change. (TailSocks)
func TestStateHasNoProxyPassword(t *testing.T) {
	a := &State{HTTPProxy: "http://log-test-user:p%40ss@proxy.invalid:3128"}
	b := &State{HTTPProxy: "http://log-test-user:other-p%40ss@second.invalid:3128"}
	if a.Equal(b) {
		t.Error("another proxy is no change")
	}
	for name, s := range map[string]string{"String": a.String(), "InterfaceDiff": a.InterfaceDiff(b)} {
		if !strings.Contains(s, "proxy.invalid:3128") {
			t.Errorf("%s does not name the proxy: %s", name, s)
		}
		for _, secret := range []string{"log-test-user", "p%40ss"} {
			if strings.Contains(s, secret) {
				t.Errorf("%s has %q: %s", name, secret, s)
			}
		}
	}
	// A new password alone is still a change.
	c := &State{HTTPProxy: "http://log-test-user:new@proxy.invalid:3128"}
	if a.Equal(c) {
		t.Error("another password is no change")
	}
}
