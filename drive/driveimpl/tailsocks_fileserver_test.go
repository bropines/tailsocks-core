// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package driveimpl

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tailscale/xnet/webdav"
	"tailscale.com/drive"
	"tailscale.com/safesocket"
	"tailscale.com/types/logger"
)

// testSocket is not in t.TempDir, whose name is too long for a socket.
func testSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "drive")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if runtime.GOOS == "windows" {
		return `\\.\pipe\` + filepath.Base(dir)
	}
	return filepath.Join(dir, "s")
}

// getShared asks for a file of the share "docs" as another device would.
func getShared(t *testing.T, addr string) (code int, body string) {
	t.Helper()
	fs := NewFileSystemForRemote(logger.Discard, nil)
	defer fs.Close()
	fs.SetFileServerAddr(addr)
	fs.SetShares([]*drive.Share{{Name: "docs", Path: "elsewhere"}})
	w := httptest.NewRecorder()
	fs.ServeHTTPWithPerms(drive.Permissions{"docs": drive.PermissionReadOnly}, w, httptest.NewRequest("GET", "/docs/a.txt", nil))
	return w.Code, w.Body.String()
}

func serveOn(t *testing.T, ln net.Listener) *FileServer {
	t.Helper()
	t.Cleanup(func() { ln.Close() })
	s, err := NewFileServerOn(ln)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.LockShares()
	s.AddShareFSLocked("docs", webdav.Dir(dir))
	s.UnlockShares()
	go s.Serve()
	return s
}

func TestFileServerOnSocket(t *testing.T) {
	ln, err := safesocket.ListenCurrentUser(testSocket(t))
	if err != nil {
		t.Fatal(err)
	}
	s := serveOn(t, ln)
	if code, body := getShared(t, s.Addr()); code != http.StatusOK || body != "text" {
		t.Errorf("%d %s", code, body)
	}
	_, where, _ := strings.Cut(s.Addr(), "|")
	for _, token := range []string{"", strings.Repeat("0", 64)} {
		if code, body := getShared(t, token+"|"+where); code != http.StatusForbidden || body != "" {
			t.Errorf("with the token %q: %d %s", token, code, body)
		}
	}
}
