// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix && !ts_omit_drive

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"tailscale.com/drive"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
)

// userServers is how many goroutines of upstream's file servers there are, also
// those that have not begun yet. Close does not wait for them, and each of them
// can still look for sudo and su after it.
func userServers() int {
	const made = "created by tailscale.com/drive/driveimpl.(*FileSystemForRemote).SetShares"
	for buf := make([]byte, 1<<20); ; buf = make([]byte, 2*len(buf)) {
		if n := runtime.Stack(buf, true); n < len(buf) {
			return strings.Count(string(buf[:n]), made)
		}
	}
}

// endUserServers returns when none of them can start anything. Otherwise it
// ends the whole process: after a failure or a panic, the cleanups would go on
// and bring back the real sudo and su.
func endUserServers() {
	for end := time.Now().Add(90 * time.Second); userServers() > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) { // upstream waits up to 30 seconds between two tries
			fmt.Fprintln(os.Stderr, "FAIL: upstream's file servers have not ended, so the real sudo and su could be started")
			os.Exit(1)
		}
	}
}

// guardLogins is before the fakes of a test. What comes too late for them
// still finds no real sudo or su, and fails the test.
func guardLogins(t *testing.T) {
	t.Helper()
	started := fakeLogins(t)
	t.Cleanup(func() { // the PATH of fakeLogins is still there
		endUserServers()
		if got := started(); got != "" {
			t.Errorf("after the test had ended, this was started:\n%s", got)
		}
	})
}

// fakeLogins makes sudo and su programs that only write down how they were
// started. sudo fails, as without a password, and su seems to work, so nothing
// else is started after it.
func fakeLogins(t *testing.T) (started func() string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "started")
	for name, code := range map[string]string{"sudo": "1", "su": "0"} {
		script := "#!/bin/sh\necho \"" + name + " $*\" >> '" + log + "'\nexit " + code + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() string {
		b, err := os.ReadFile(log)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return string(b)
	}
}

// shareAll does what tailscaled does with the shares that it has at its start,
// after a change, and for a request while there is no file server.
func shareAll(t *testing.T, as string) drive.FileSystemForRemote {
	t.Helper()
	sys := tsd.NewSystem()
	hookSetSysDrive.Get()(sys, logger.Discard) // upstream logs after the end
	fs := sys.DriveForRemote.Get()
	t.Cleanup(func() { closeShares(fs) })
	shares := []*drive.Share{{Name: "a", Path: t.TempDir(), As: as}}
	for range 2 {
		fs.SetShares(shares)
		w := httptest.NewRecorder()
		fs.ServeHTTPWithPerms(drive.Permissions{"a": drive.PermissionReadOnly}, w, httptest.NewRequest("GET", "/a/file", nil))
		if w.Code < http.StatusInternalServerError {
			t.Errorf("a request without a file server: %d %s", w.Code, w.Body)
		}
		shares = append(shares, &drive.Share{Name: "b", Path: t.TempDir(), As: as})
	}
	return fs
}

func closeShares(fs drive.FileSystemForRemote) {
	fs.Close()
	endUserServers()
}

func TestDriveWithoutRootIsNobodyElse(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("NOT CHECKED: this test needs a user without root")
	}
	if drive.AllowShareAs() {
		t.Error("without root, tailscaled would share as another user")
	}
	guardLogins(t)
	started := fakeLogins(t)
	shareAll(t, "first")
	if n := userServers(); n != 0 {
		t.Errorf("without root, tailscaled has started %d file servers", n)
	}

	// The same with upstream's rule shows that the fakes are found. It starts
	// them in other goroutines, and what it starts for "first" would be in the
	// log before all of this is there for "second".
	was := drive.DisallowShareAs
	drive.DisallowShareAs = false
	fs := shareAll(t, "second")
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		got := started()
		if strings.Contains(got, "sudo -n -u second ") && strings.Contains(got, "su second -c true") &&
			strings.Contains(got, "serve-taildrive") {
			break
		}
		if time.Now().After(end) {
			t.Errorf("upstream's rule did not start sudo and su, so this test shows nothing:\n%s", got)
			break
		}
	}
	if userServers() == 0 {
		t.Error("upstream's file servers cannot be seen, so nobody would wait for them")
	}
	closeShares(fs)
	drive.DisallowShareAs = was
	if got := started(); strings.Contains(got, "first") {
		t.Errorf("without root, tailscaled has started:\n%s", got)
	}
}

func TestDriveAsRootIsAsUpstream(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT CHECKED: this test needs root")
	}
	if !drive.AllowShareAs() {
		t.Error("as root, tailscaled must share as each user")
	}
}
