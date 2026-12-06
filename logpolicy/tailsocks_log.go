package logpolicy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"strconv"
	"sync"
	"time"
)

// TailSocks Desktop starts tailscaled with a file as its stderr, opened for
// appending, and may end while tailscaled goes on running. It sets both
// variables, and then tailscaled keeps that file small by itself.
const (
	ownLogFile  = "TS_OWN_LOG_FILE"  // the file that stderr goes to
	ownLogLimit = "TS_OWN_LOG_LIMIT" // in bytes
)

const ownLogRetry = 10 * time.Second // after an error

// ownLog is nil without these variables.
var ownLog *limitedLog

// Before main, so that also the lines from before Options.New go through it.
func init() {
	if ownLog = newOwnLog(); ownLog != nil {
		log.SetOutput(stderrWriter{})
	}
}

func newOwnLog() *limitedLog {
	path, limit := os.Getenv(ownLogFile), os.Getenv(ownLogLimit)
	if path == "" && limit == "" {
		return nil
	}
	// Other programs that tailscaled starts do not write its log.
	os.Unsetenv(ownLogFile)
	os.Unsetenv(ownLogLimit)
	n, err := strconv.ParseInt(limit, 10, 64)
	if path == "" || err != nil || n <= 0 {
		log.Printf("tailsocks: the log is not limited: %s=%q, %s=%q", ownLogFile, path, ownLogLimit, limit)
		return nil
	}
	return &limitedLog{path: path, limit: n, out: os.Stderr}
}

func writeStderr(b []byte) (int, error) {
	if ownLog == nil {
		return os.Stderr.Write(b)
	}
	return ownLog.Write(b)
}

// limitedLog is FILE, where all lines go, and FILE.1 with the lines from
// before. When a line has no room any more, FILE is copied to FILE.1 and made
// empty. It is not renamed: stderr would stay with it, and Windows does not
// rename an open file. As every line comes through Write, none can get lost
// between the copy and the new beginning. Only what Go writes to stderr by
// itself, when the program crashes, does not come through here.
//
// Passwords are covered before they are in the file. After that nobody else
// may change it: TailSocks would write over what has moved meanwhile. So there
// is a lock on FILE for as long as this process runs. If TailSocks has it, for
// example to shorten FILE, the next line tries again. A tailscaled without
// this patch has no lock, and then TailSocks does both.
type limitedLog struct {
	path  string
	limit int64
	out   *os.File

	mu    sync.Mutex
	f     *os.File  // FILE with the lock; nil without it
	retry time.Time // after an error nothing is tried before
	told  string    // the last error in the log
}

func (l *limitedLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now(); !now.Before(l.retry) {
		// An error must not cost any line.
		if err := l.makeRoom(int64(len(b))); err == nil {
			l.told = ""
		} else {
			l.retry = now.Add(ownLogRetry)
			if l.told != err.Error() {
				l.told = err.Error()
				fmt.Fprintf(l.out, "%s tailsocks: the log cannot be kept small: %v\n", now.Format("2006/01/02 15:04:05"), err)
			}
		}
	}
	return l.out.Write(coverPasswords(b))
}

func (l *limitedLog) makeRoom(n int64) error {
	if l.f == nil {
		f, err := l.take()
		if f == nil {
			return err
		}
		l.f = f
	}
	fi, err := l.f.Stat()
	if err != nil || fi.Size() == 0 || fi.Size()+n <= l.limit {
		return err
	}
	return l.rotate(fi.Size())
}

// take returns nil, nil while somebody else has the lock.
func (l *limitedLog) take() (*os.File, error) {
	f, err := os.OpenFile(l.path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	ok := false
	here, err := f.Stat()
	if err == nil {
		var out os.FileInfo
		if out, err = l.out.Stat(); err == nil && !os.SameFile(here, out) {
			err = fmt.Errorf("stderr does not go to %s", l.path)
		}
	}
	if err == nil {
		ok, err = lockOwnLog(f)
	}
	if !ok {
		f.Close()
		return nil, err
	}
	return f, nil
}

// rotate empties FILE only when FILE.1 is complete and on the disk.
func (l *limitedLog) rotate(size int64) error {
	start := int64(0) // everything, so that a reader finds its place again
	if size > 2*l.limit {
		// After errors. FILE.1 has a limit too.
		start = size - l.limit
		b := make([]byte, 64<<10)
		n, _ := l.f.ReadAt(b, start)
		if n := int64(bytes.IndexByte(b[:n], '\n') + 1); start+n < size { // not behind the only line
			start += n
		}
	}
	old, err := os.OpenFile(l.path+".1", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(old, io.NewSectionReader(l.f, start, 2*l.limit))
	if err == nil {
		err = old.Sync()
	}
	if err = errors.Join(err, old.Close()); err != nil {
		// Such as a full disk. A part would look like older lines.
		return errors.Join(err, os.Remove(old.Name()))
	}
	return l.f.Truncate(0)
}

// A proxy's password is in the address that net/tshttpproxy logs, and in the
// beginning of a header. TailSocks covers the same two in the log of a
// tailscaled without this patch: secretsInLog in go/internal/supervisor.
var passwordsInLog = []*regexp.Regexp{
	// Go writes "/" and "@" in a password as %XX.
	regexp.MustCompile(`://[^\s/"@:]*:([^\s/"@]*)@`),
	regexp.MustCompile(`\(auth "\w+ ([^"\n]+)"`),
}

// coverPasswords puts as many asterisks over them. It does not change b, which
// belongs to the caller of Write.
func coverPasswords(b []byte) []byte {
	out := b
	for _, re := range passwordsInLog {
		for _, m := range re.FindAllSubmatchIndex(b, -1) {
			if &out[0] == &b[0] {
				out = bytes.Clone(b)
			}
			copy(out[m[2]:m[3]], bytes.Repeat([]byte("*"), m[3]-m[2]))
		}
	}
	return out
}
