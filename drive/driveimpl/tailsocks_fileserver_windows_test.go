// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package driveimpl

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"
	"tailscale.com/safesocket"
)

// These pipes really serve, and only their owner or their access list is not
// like that of this user's own ones. So only the check can refuse them. Before
// patch 99e it was safesocket.ConnectContext, which gets the file from both.
//
// "safesocket.Listen" is no such pipe: without an administrator's rights it
// serves nobody (patch 99c), and then every dialer fails.
func TestFileServerOfAnotherUser(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := user.User.Sid.String()
	for _, tt := range []struct {
		what, sddl string
		admin      bool // only an administrator can make it
	}{
		{"another user could serve it too", fmt.Sprintf("O:%sD:P(A;;GWGR;;;%s)(A;;GWGR;;;BU)", me, me), false},
		{"it belongs to the administrators", fmt.Sprintf("O:BAD:P(A;;GWGR;;;%s)", me), true},
	} {
		ln, err := winio.ListenPipe(testSocket(t), &winio.PipeConfig{SecurityDescriptor: tt.sddl})
		if err != nil && tt.admin {
			t.Logf("NOT CHECKED: %s: this needs an administrator: %v", tt.what, err)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		addr := serveOn(t, ln).Addr()
		if code, body := getShared(t, addr); code != http.StatusBadGateway || strings.Contains(body, "text") {
			t.Errorf("%s: tailscaled has used it: %d %s", tt.what, code, body)
		}

		token, pipe, _ := strings.Cut(addr, "|")
		tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return safesocket.ConnectContext(ctx, pipe)
		}}
		res, err := (&http.Client{Transport: tr}).Get("http://old/" + token + "/docs/a.txt")
		if err != nil {
			t.Errorf("%s: it serves nobody, so this shows nothing: %v", tt.what, err)
			continue
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK || string(b) != "text" || err != nil {
			t.Errorf("%s: without the check: %s %q, %v", tt.what, res.Status, b, err)
		}
	}
}
