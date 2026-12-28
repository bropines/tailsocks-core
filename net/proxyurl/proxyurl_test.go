// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package proxyurl

import (
	"net/url"
	"testing"
)

func TestForLog(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "",
		"http://proxy:80":            "http://proxy:80",
		"http://me:secret@proxy:80":  "http://redacted@proxy:80",
		"socks5://token@[fd00::1]:1": "socks5://redacted@[fd00::1]:1",
		"http://:secret@proxy":       "http://redacted@proxy",
		"http://me:100%@proxy":       "(a URL that cannot be read)",
	} {
		if got := ForLogString(in); got != want {
			t.Errorf("ForLogString(%q) = %q, want %q", in, got, want)
		}
	}
	u := &url.URL{Scheme: "http", User: url.UserPassword("me", "secret"), Host: "proxy"}
	ForLog(u)
	if u.String() != "http://me:secret@proxy" {
		t.Errorf("ForLog changed the URL that is used: %v", u)
	}
	if got := ForLog(nil); got != "<nil>" {
		t.Errorf("no proxy: %q", got)
	}
}
