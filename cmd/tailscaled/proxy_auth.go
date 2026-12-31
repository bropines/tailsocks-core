// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy

package main

// TailSocks: the HTTP proxy asks for the same user name and password as the
// SOCKS5 proxy (TS_SOCKS5_USER, TS_SOCKS5_PASS): either of them set turns it
// on. With neither, nothing here does anything. TS_HTTP_PROXY_AUTH=0 leaves
// the HTTP proxy without them (httpProxyCredentials).

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"unicode"
)

type runtimeProxyAuthState struct {
	user     string
	pass     string
	httpAuth bool
}

var runtimeProxyAuth atomic.Pointer[runtimeProxyAuthState]

func currentProxyAuth() (user, pass string, httpAuth bool) {
	if s := runtimeProxyAuth.Load(); s != nil {
		return s.user, s.pass, s.httpAuth
	}
	return os.Getenv("TS_SOCKS5_USER"), os.Getenv("TS_SOCKS5_PASS"), os.Getenv("TS_HTTP_PROXY_AUTH") != "0"
}

// setRuntimeProxyAuth updates the SOCKS5 and HTTP proxy credentials at runtime.
// When httpAuth is true and credentials are non-empty, they are validated for
// HTTP Basic auth before being applied.
func setRuntimeProxyAuth(user, pass string, httpAuth bool) error {
	if httpAuth && (user != "" || pass != "") {
		if err := checkProxyAuth(user, pass); err != nil {
			return err
		}
	}
	runtimeProxyAuth.Store(&runtimeProxyAuthState{
		user:     user,
		pass:     pass,
		httpAuth: httpAuth,
	})
	return nil
}

func socksProxyCredentials() (user, pass string) {
	user, pass, _ = currentProxyAuth()
	return user, pass
}

// httpProxyCredentials returns what the HTTP proxy asks for: the SOCKS5
// proxy's user name and password, or none when TS_HTTP_PROXY_AUTH is "0". The
// Android app sets that while its switch is off, the default there: Android's
// own proxy settings cannot send a password, and its HTTP proxy asked for none
// before. Unset, as the desktop app leaves it, it asks for them.
//
// Not envknob: it logs the values.
func httpProxyCredentials() (user, pass string) {
	user, pass, httpAuth := currentProxyAuth()
	if !httpAuth {
		return "", ""
	}
	return user, pass
}

// requireProxyAuthDynamic enforces Basic auth using the live runtime credentials
// (falling back to startup environment variables when unset). When local is
// false (LAN listener), credentials are always enforced regardless of httpAuth.
func requireProxyAuthDynamic(local bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var user, pass string
		if local {
			user, pass = httpProxyCredentials()
		} else {
			user, pass = socksProxyCredentials()
		}
		if user == "" && pass == "" {
			next.ServeHTTP(w, r)
			return
		}
		want := sha256.Sum256([]byte(user + ":" + pass))
		got := sha256.Sum256(proxyCredentials(r.Header["Proxy-Authorization"]))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			lanRefused(w, r) // TailSocks desktop: see lan_http.go
			w.Header().Set("Proxy-Authenticate", `Basic realm="TailSocks", charset="UTF-8"`)
			http.Error(w, "this proxy needs a user name and a password", http.StatusProxyAuthRequired)
			return
		}
		r.Header.Del("Proxy-Authorization")
		next.ServeHTTP(w, r)
	})
}

// checkProxyAuth returns why Basic authentication (RFC 7617) cannot carry
// these credentials. The error must not repeat them: it goes into the log.
func checkProxyAuth(user, pass string) error {
	if strings.Contains(user, ":") {
		return errors.New("the proxy user name (TS_SOCKS5_USER) must not contain a colon")
	}
	if strings.ContainsFunc(user+pass, unicode.IsControl) {
		return errors.New("the proxy user name and password (TS_SOCKS5_USER, TS_SOCKS5_PASS) must not contain control characters")
	}
	return nil
}

// requireProxyAuth lets only requests with the credentials through to next,
// which never sees the header with them. Every request is checked, also the
// later ones of a connection, and before anything is resolved or dialed.
func requireProxyAuth(user, pass string, next http.Handler) http.Handler {
	if user == "" && pass == "" {
		return next
	}
	// The user name has no colon, so this is unambiguous. Comparing hashes
	// does not even tell the length.
	want := sha256.Sum256([]byte(user + ":" + pass))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := sha256.Sum256(proxyCredentials(r.Header["Proxy-Authorization"]))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			lanRefused(w, r) // TailSocks desktop: see lan_http.go
			w.Header().Set("Proxy-Authenticate", `Basic realm="TailSocks", charset="UTF-8"`)
			http.Error(w, "this proxy needs a user name and a password", http.StatusProxyAuthRequired)
			return
		}
		r.Header.Del("Proxy-Authorization")
		next.ServeHTTP(w, r)
	})
}

// proxyCredentials returns "user:password" from the Proxy-Authorization
// header, or nil, which is never right, if the header is missing, malformed
// or there more than once.
func proxyCredentials(header []string) []byte {
	if len(header) != 1 {
		return nil
	}
	scheme, token, _ := strings.Cut(header[0], " ")
	if !strings.EqualFold(scheme, "Basic") {
		return nil
	}
	b, err := base64.StdEncoding.Strict().DecodeString(strings.TrimLeft(token, " "))
	if err != nil {
		return nil
	}
	return b
}
