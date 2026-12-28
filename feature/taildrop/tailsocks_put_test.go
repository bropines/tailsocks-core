// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package taildrop

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"tailscale.com/util/must"
)

// A transfer that broke off leaves its partial file. The next file with that
// name may be shorter, and must not end with the rest of the old one.
func TestTailSocksShorterFile(t *testing.T) {
	old := strings.Repeat("old", 1000)
	for _, want := range []string{"", "a shorter file", strings.Repeat("longer ", 1000)} {
		dir := t.TempDir()
		m := managerOptions{Logf: t.Logf, fileOps: must.Get(newFileOps(dir))}.New()
		defer m.Shutdown()
		broken := io.MultiReader(strings.NewReader(old), iotest.ErrReader(errors.New("broken")))
		if _, err := m.PutFile("id", "f", broken, 0, -1); err == nil {
			t.Fatal("the broken transfer has worked")
		}
		n, err := m.PutFile("id", "f", strings.NewReader(want), 0, int64(len(want)))
		if err != nil || n != int64(len(want)) {
			t.Fatalf("got %d, %v; want %d", n, err, len(want))
		}
		if got := must.Get(os.ReadFile(filepath.Join(dir, "f"))); string(got) != want {
			t.Errorf("a file of %d bytes has %d bytes", len(want), len(got))
		}
	}
}

// A second transfer of a name that is being received is refused before it
// touches the file: it neither cuts the file nor has it deleted later.
func TestTailSocksSecondTransferHarmless(t *testing.T) {
	for _, offset := range []int64{0, 100} {
		dir := t.TempDir()
		m := managerOptions{Logf: t.Logf, fileOps: must.Get(newFileOps(dir))}.New()
		defer m.Shutdown()
		want := bytes.Repeat([]byte("first "), 1000)
		r, w := io.Pipe()
		done := make(chan error, 1)
		go func() {
			_, err := m.PutFile("id", "f", r, 0, int64(len(want)))
			done <- err
		}()
		must.Get(w.Write(want[:3000])) // returns once the first transfer has read it all
		if _, err := m.PutFile("id", "f", strings.NewReader("second"), offset, 6); !errors.Is(err, ErrFileExists) {
			t.Errorf("offset %d: the second transfer: %v, want %v", offset, err, ErrFileExists)
		}
		m.deleter.mu.Lock()
		queued := len(m.deleter.byName)
		m.deleter.mu.Unlock()
		if queued != 0 {
			t.Errorf("offset %d: the file being received is queued for deletion", offset)
		}
		must.Get(w.Write(want[3000:]))
		must.Do(w.Close())
		must.Do(<-done)
		if got := must.Get(os.ReadFile(filepath.Join(dir, "f"))); !bytes.Equal(got, want) {
			t.Errorf("offset %d: the second transfer has damaged the first one: %d bytes, want %d", offset, len(got), len(want))
		}
	}
}

// A transfer that is refused its file, or breaks off, lets go of the name, and
// one that is resumed ends where it should.
func TestTailSocksNameIsFreeAgain(t *testing.T) {
	dir := t.TempDir()
	m := managerOptions{Logf: t.Logf, fileOps: must.Get(newFileOps(dir)), DirectFileMode: true}.New()
	defer m.Shutdown()
	if _, err := m.PutFile("id", "f", strings.NewReader("x"), 5, 1); err == nil || errors.Is(err, ErrFileExists) {
		t.Fatalf("an offset past the end: %v, want it refused as out of range", err)
	}
	broken := io.MultiReader(strings.NewReader("0123456789"), iotest.ErrReader(errors.New("broken")))
	if _, err := m.PutFile("id", "f", broken, 0, -1); err == nil || errors.Is(err, ErrFileExists) {
		t.Fatalf("the broken transfer: %v, want its own error", err)
	}
	if n, err := m.PutFile("id", "f", strings.NewReader("abc"), 4, 3); err != nil || n != 7 {
		t.Fatalf("resumed: got %d, %v; want 7", n, err)
	}
	if got := string(must.Get(os.ReadFile(filepath.Join(dir, "f")))); got != "0123abc" {
		t.Errorf("resumed: got %q", got)
	}
	if n := len(m.IncomingFiles()); n != 0 {
		t.Errorf("%d transfers still listed", n)
	}
}
