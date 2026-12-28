// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package logpolicy

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const ownLogChild = "TAILSOCKS_TEST_OWN_LOG"

// newTestLog is a log in a file that is opened like TailSocks opens it.
func newTestLog(t *testing.T, limit int64) *limitedLog {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log")
	out, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	sink := &limitedLog{path: path, limit: limit, out: out}
	t.Cleanup(func() {
		out.Close()
		if sink.f != nil {
			sink.f.Close()
		}
	})
	return sink
}

func (sink *limitedLog) line(t *testing.T, s string) {
	t.Helper()
	if n, err := sink.Write([]byte(s + "\n")); n != len(s)+1 || err != nil {
		t.Fatalf("%d, %v", n, err)
	}
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// No line is lost: after each one FILE.1 and FILE together end with all lines
// since the beginning of FILE.1, and neither is too long.
func TestOwnLogRotates(t *testing.T) {
	const limit = 1000
	sink := newTestLog(t, limit)
	all, rotations := "", 0
	for n := range 300 {
		s := fmt.Sprintf("line %d %s", n, strings.Repeat("x", n%90))
		sink.line(t, s)
		all += s + "\n"
		now, old := readLog(t, sink.path), ""
		if b, err := os.ReadFile(sink.path + ".1"); err == nil {
			old = string(b)
		}
		if len(now) > limit || len(old) > limit {
			t.Fatalf("%d and %d bytes", len(now), len(old))
		}
		if now == s+"\n" && n > 0 {
			rotations++
			if len(old)+len(now) <= limit {
				t.Fatalf("it rotated too early: %d and %d bytes", len(old), len(now))
			}
		}
		if !strings.HasSuffix(all, old+now) || !strings.HasPrefix(old+now, "line ") || rotations == 0 && now != all {
			t.Fatalf("after %q there is\n%s---\n%s", s, old, now)
		}
	}
	if rotations < 5 {
		t.Errorf("%d rotations", rotations)
	}

	// A line that is longer than the limit is kept, and only that.
	long := strings.Repeat("y", 2*limit)
	sink.line(t, long)
	if readLog(t, sink.path) != long+"\n" {
		t.Error("the long line is not alone in the log")
	}
	sink.line(t, "next")
	if old := readLog(t, sink.path+".1"); readLog(t, sink.path) != "next\n" || len(old) != limit || !strings.HasSuffix(old, "yy\n") {
		t.Errorf("after the long line FILE.1 has %d bytes", len(old))
	}
}

// If the copy fails, the log keeps every line, and says why, but only once.
// When it works again, FILE.1 still has no more than its limit.
func TestOwnLogFailure(t *testing.T) {
	const limit = 1000
	sink := newTestLog(t, limit)
	if err := os.Mkdir(sink.path+".1", 0o700); err != nil {
		t.Fatal(err)
	}
	for n := range 100 {
		if n > 50 {
			sink.retry = time.Time{}
		}
		sink.line(t, fmt.Sprintf("line %d %s", n, strings.Repeat("x", 40)))
	}
	got := readLog(t, sink.path)
	if n := strings.Count(got, "cannot be kept small"); n != 1 {
		t.Errorf("the error is there %d times", n)
	}
	for n := range 100 {
		if !strings.Contains(got, fmt.Sprintf("line %d ", n)) {
			t.Errorf("line %d is missing", n)
		}
	}
	if err := os.Remove(sink.path + ".1"); err != nil {
		t.Fatal(err)
	}
	sink.line(t, "too early")
	if _, err := os.Stat(sink.path + ".1"); err == nil {
		t.Error("it did not wait before it tried again")
	}
	sink.retry = time.Time{}
	sink.line(t, "again")
	old := readLog(t, sink.path+".1")
	if readLog(t, sink.path) != "again\n" || len(old) > limit || len(old) < limit/2 ||
		!strings.HasPrefix(old, "line ") || !strings.HasSuffix(old, "too early\n") {
		t.Errorf("after the error FILE.1 is %q", old)
	}
}

// While TailSocks has the lock, nothing is rotated and nothing is lost.
func TestOwnLogLock(t *testing.T) {
	sink := newTestLog(t, 100)
	layer, err := os.OpenFile(sink.path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer layer.Close()
	if ok, err := lockOwnLog(layer); !ok || err != nil {
		t.Fatalf("%v, %v", ok, err)
	}
	line := strings.Repeat("z", 60)
	for range 3 {
		sink.line(t, line)
	}
	if got := readLog(t, sink.path); got != strings.Repeat(line+"\n", 3) {
		t.Errorf("without the lock: %q", got)
	}
	layer.Close()
	sink.line(t, "mine")
	if got := readLog(t, sink.path); got != "mine\n" {
		t.Errorf("with the lock: %q", got)
	}
	// Now TailSocks cannot get it, but everybody can read the file.
	layer, err = os.OpenFile(sink.path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer layer.Close()
	if ok, err := lockOwnLog(layer); ok || err != nil {
		t.Errorf("a second lock: %v, %v", ok, err)
	}
}

// Another file than the one behind stderr is never changed.
func TestOwnLogOtherFile(t *testing.T) {
	sink := newTestLog(t, 100)
	other := sink.path + " of somebody else"
	const text = "not ours\n"
	if err := os.WriteFile(other, []byte(strings.Repeat(text, 50)), 0o600); err != nil {
		t.Fatal(err)
	}
	mine := sink.path
	sink.path = other
	sink.line(t, "kept")
	if readLog(t, other) != strings.Repeat(text, 50) {
		t.Error("the other file has changed")
	}
	if got := readLog(t, mine); !strings.Contains(got, "stderr does not go to") || !strings.HasSuffix(got, "kept\n") {
		t.Errorf("%q", got)
	}
}

func TestOwnLogPasswords(t *testing.T) {
	sink := newTestLog(t, 1<<20)
	for in, want := range map[string]string{
		`using proxy "http://me:p%40ss@web:80" for URL: "https://x/key?v=1"`:       `using proxy "http://me:******@web:80" for URL: "https://x/key?v=1"`,
		`from http://me:pw@web:80 for target "x:443" (auth "Basic bWU6cHc="): 200`: `from http://me:**@web:80 for target "x:443" (auth "Basic ********"): 200`,
		`two http://a:x@h socks5://b:yy@h`:                                         `two http://a:*@h socks5://b:**@h`,
		`http://me@web:80 and http://[::1]:80/a@b`:                                 `http://me@web:80 and http://[::1]:80/a@b`,
	} {
		b := []byte(in + "\n")
		if n, err := sink.Write(b); n != len(b) || err != nil {
			t.Fatalf("%d, %v", n, err)
		}
		if string(b) != in+"\n" {
			t.Errorf("the caller's line is now %q", b)
		}
		if got := readLog(t, sink.path); !strings.HasSuffix(got, want+"\n") {
			t.Errorf("%s\ngot  %s\nwant %s", in, got, want)
		}
	}
}

// The real way: a process with its stderr in the file. It writes before and
// after Options.New, and its own children do not get the variables.
func TestOwnLogOfProcess(t *testing.T) {
	if os.Getenv(ownLogChild) != "" {
		log.Printf("early http://me:hunter2@proxy")
		pol := Options{Collection: "tailsocks-test.invalid", Dir: os.Getenv(ownLogChild), CmdName: "test"}.New()
		defer pol.Close()
		for n := range 200 {
			log.Printf("number %d http://me:hunter2@proxy", n)
		}
		log.Printf("variables: %q %q", os.Getenv(ownLogFile), os.Getenv(ownLogLimit))
		return
	}
	for _, limited := range []bool{true, false} {
		dir := t.TempDir()
		path := filepath.Join(dir, "log")
		out, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestOwnLogOfProcess$")
		cmd.Env = append(os.Environ(), ownLogChild+"="+dir, "TS_NO_LOGS_NO_SUPPORT=true")
		if limited {
			cmd.Env = append(cmd.Env, ownLogFile+"="+path, ownLogLimit+"=3000")
		}
		cmd.Stderr = out
		err = cmd.Run()
		out.Close()
		if err != nil {
			t.Fatal(err)
		}
		now := readLog(t, path)
		if !limited {
			if _, err := os.Stat(path + ".1"); err == nil || !strings.Contains(now, "early http://me:hunter2@") {
				t.Errorf("without the variables it is not as before: %v\n%s", err, now)
			}
			continue
		}
		old := readLog(t, path+".1")
		if len(now) > 3000 || len(old) > 3000 || !strings.Contains(old+now, `variables: "" ""`) || !strings.Contains(old+now, "number 199 ") {
			t.Errorf("%d and %d bytes:\n%s---\n%s", len(old), len(now), old, now)
		}
		if strings.Contains(old+now, "hunter2") || !strings.Contains(old+now, "me:*******@proxy") {
			t.Errorf("the password is not covered:\n%s", old+now)
		}
	}
}

func TestOwnLogVariables(t *testing.T) {
	for _, tt := range []struct {
		file, limit string
		want        int64
	}{{"", "", 0}, {"f", "", 0}, {"", "5", 0}, {"f", "-5", 0}, {"f", "5 MB", 0}, {"f", "5", 5}} {
		t.Setenv(ownLogFile, tt.file)
		t.Setenv(ownLogLimit, tt.limit)
		sink := newOwnLog()
		if (sink != nil) != (tt.want > 0) || sink != nil && (sink.limit != tt.want || sink.path != tt.file) {
			t.Errorf("%q, %q: %+v", tt.file, tt.limit, sink)
		}
	}
}

func TestCoverPasswords(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{`http://user:a:b@one socks5://:p%40ss@two`, `http://user:***@one socks5://:******@two`},
		{`(auth "Basic abc=") (auth "Bearer_2 one two")`, `(auth "Basic ****") (auth "Bearer_2 *******")`},
		{`http://host:80/ x://bad/name:a@b (auth "Basic ")`, `http://host:80/ x://bad/name:a@b (auth "Basic ")`},
		{"(auth \"A unfinished\nhttp://u:π@h", "(auth \"A unfinished\nhttp://u:**@h"},
		{`http://u:@host (auth "A x")`, `http://u:@host (auth "A *")`},
	} {
		in := []byte(tt.in)
		if got := string(coverPasswords(in)); got != tt.want || string(in) != tt.in {
			t.Errorf("coverPasswords(%q) = %q, want %q; input now %q", tt.in, got, tt.want, in)
		}
	}
}
