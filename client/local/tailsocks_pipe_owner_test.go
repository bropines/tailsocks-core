// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package local

import (
	"reflect"
	"testing"

	"tailscale.com/paths"
	"tailscale.com/safesocket"
)

func TestConnectForChecksOwner(t *testing.T) {
	checked := reflect.ValueOf(safesocket.ConnectCurrentUserContext).Pointer()
	plain := reflect.ValueOf(safesocket.ConnectContext).Pointer()
	for _, tt := range []struct {
		goos, sock string
		checked    bool
	}{
		{"windows", `\\.\pipe\tailsocks-S-1-5-21-1-1001-0102-0123456789ab`, true},
		{"windows", `\\.\pipe\tailsocks-tailscaled-S-1-5-21-1-1001`, true},
		{"windows", `\\.\PIPE\anything`, true},
		{"windows", paths.WindowsProtectedPipePrefix + `TailSocks\tailscaled`, false},
		{"windows", `\\.\pipe\protectedprefix\administrators\TailSocks\tailscaled`, false},
		{"linux", "/run/user/1000/tailsocks-0102/0123456789ab.sock", false},
		{"darwin", "/tmp/a.sock", false},
	} {
		if got := reflect.ValueOf(connectFor(tt.goos, tt.sock)).Pointer() == checked; got != tt.checked {
			t.Errorf("%s %s: checks the owner: %v, want %v", tt.goos, tt.sock, got, tt.checked)
		}
		if !tt.checked && reflect.ValueOf(connectFor(tt.goos, tt.sock)).Pointer() != plain {
			t.Errorf("%s %s: neither of the two", tt.goos, tt.sock)
		}
	}
}
