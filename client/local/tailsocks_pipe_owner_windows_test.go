// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package local

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/go-winio"
	"tailscale.com/safesocket"
)

// serveStatus answers LocalAPI's status on ln and counts the requests.
func serveStatus(t *testing.T, ln net.Listener) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, "{}")
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return &n
}

func testPipe(name string) string {
	return fmt.Sprintf(`\\.\pipe\tailsocks-test-local-%d-%d-%s`, os.Getpid(), time.Now().UnixNano(), name)
}

func askStatus(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	lc := &Client{Socket: path, UseSocketOnly: true, OmitAuth: true}
	_, err := lc.Status(ctx)
	return err
}

// `tailscale --socket` for a proxy account sends nothing to a pipe that
// another user may serve. Such a user would own it; only administrators may
// set another owner, so here it is ours, but anybody may serve it.
func TestSocketOfAnotherUserGetsNothing(t *testing.T) {
	path := testPipe("shared")
	ln, err := winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;WD)"})
	if err != nil {
		t.Fatal(err)
	}
	requests := serveStatus(t, ln)
	err = askStatus(path)
	if err == nil || !strings.Contains(err.Error(), "refusing to talk to it") {
		t.Fatalf("got %v; want a refusal", err)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("the pipe got %d requests", n)
	}
	t.Logf("refused: %v", err)
}

// CONTROL: the pipe of a tailscaled of the current user works.
func TestSocketOfCurrentUserWorks(t *testing.T) {
	path := testPipe("own")
	ln, err := safesocket.ListenCurrentUser(path)
	if err != nil {
		t.Fatal(err)
	}
	requests := serveStatus(t, ln)
	if err := askStatus(path); err != nil {
		t.Fatal(err)
	}
	if n := requests.Load(); n != 1 {
		t.Fatalf("the pipe got %d requests, want 1", n)
	}
}
