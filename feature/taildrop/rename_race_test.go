// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package taildrop

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailscale.com/util/must"
)

// pausedRename stops the real Rename after it has seen the destination and
// before it opens it. Nothing in Rename changes: the partial file is a FIFO,
// and reading one waits for somebody who writes. An empty one has size 0 and
// the checksum of an empty file, like the destination.
type pausedRename struct {
	FileOps
	t      *testing.T
	paused func() // the destination was seen and is not open yet
}

func (p pausedRename) Rename(oldPath, newName string) (string, error) {
	if err := os.Remove(oldPath); err != nil {
		return "", err
	}
	if err := syscall.Mkfifo(oldPath, 0o600); err != nil {
		return "", err
	}
	type result struct {
		path string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		path, err := p.FileOps.Rename(oldPath, newName)
		done <- result{path, err}
	}()
	// This opens only when Rename opens the other end, after its os.Stat of
	// the destination. Without blocking, so that a fix that never opens it
	// does not stop the test.
	var w *os.File
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		fd, err := syscall.Open(oldPath, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			w = os.NewFile(uintptr(fd), oldPath)
			break
		}
		select {
		case r := <-done:
			p.t.Log("NOT CHECKED: Rename never read the partial file")
			return r.path, r.err
		default:
		}
		if time.Now().After(end) {
			p.t.Fatalf("NOT CHECKED: nobody reads the partial file: %v", err)
		}
	}
	p.paused()
	w.Close() // the partial file ends here
	r := <-done
	return r.path, r.err
}

// TestRenameWhileTheFileIsTaken: a file is received twice with the same
// content. The layer takes the first one out of the folder while the second
// one is compared with it. The second one must still arrive.
func TestRenameWhileTheFileIsTaken(t *testing.T) {
	t.Run("taken", func(t *testing.T) { testRename(t, true) })
	// The control: with the same FIFO and pause, but nobody takes the file.
	t.Run("left there", func(t *testing.T) { testRename(t, false) })
}

func testRename(t *testing.T, take bool) {
	dir, taken := t.TempDir(), filepath.Join(t.TempDir(), "taken")
	first := managerOptions{Logf: t.Logf, fileOps: must.Get(newFileOps(dir))}.New()
	defer first.Shutdown()
	must.Get(first.PutFile("id", "f", strings.NewReader(""), 0, 0))

	var logged strings.Builder
	second := managerOptions{
		Logf: func(format string, args ...any) {
			logged.WriteString(format + "\n")
			t.Logf(format, args...)
		},
		fileOps: pausedRename{must.Get(newFileOps(dir)), t, func() {
			if take {
				must.Do(os.Rename(filepath.Join(dir, "f"), taken)) // the layer also makes it disappear
			}
		}},
	}.New()
	defer second.Shutdown()
	_, err := second.PutFile("id", "f", strings.NewReader(""), 0, 0)
	if _, statErr := os.Stat(taken); (statErr == nil) != take {
		t.Fatalf("NOT CHECKED: taken: %v, want %v", statErr == nil, take)
	}
	if err != nil {
		t.Errorf("the second transfer failed: %v", err)
	}
	if strings.Contains(logged.String(), "put %s error") {
		t.Error("it is in the log too")
	}
}
