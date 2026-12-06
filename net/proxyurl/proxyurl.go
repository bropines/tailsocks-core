// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package proxyurl makes the URL of a proxy safe for the log. (TailSocks)
package proxyurl

import "net/url"

// ForLog is u without its user name and password. url.URL.Redacted keeps the
// name, but some proxies take a token as the name.
func ForLog(u *url.URL) string {
	if u == nil {
		return "<nil>"
	}
	if u.User == nil {
		return u.String()
	}
	c := *u
	c.User = url.User("redacted")
	return c.String()
}

// ForLogString is ForLog for a URL that is a string.
func ForLogString(s string) string {
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return "(a URL that cannot be read)" // not err: it has the URL
	}
	return ForLog(u)
}
