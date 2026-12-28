// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package logpolicy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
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

func (sink *limitedLog) Write(b []byte) (int, error) {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if now := time.Now(); !now.Before(sink.retry) {
		// An error must not cost any line.
		if err := sink.makeRoom(int64(len(b))); err == nil {
			sink.told = ""
		} else {
			sink.retry = now.Add(ownLogRetry)
			if sink.told != err.Error() {
				sink.told = err.Error()
				fmt.Fprintf(sink.out, "%s tailsocks: the log cannot be kept small: %v\n", now.Format("2006/01/02 15:04:05"), err)
			}
		}
	}
	return sink.out.Write(coverPasswords(b))
}

func (sink *limitedLog) makeRoom(n int64) error {
	if sink.f == nil {
		f, err := sink.take()
		if f == nil {
			return err
		}
		sink.f = f
	}
	fi, err := sink.f.Stat()
	if err != nil || fi.Size() == 0 || fi.Size()+n <= sink.limit {
		return err
	}
	return sink.rotate(fi.Size())
}

// take returns nil, nil while somebody else has the lock.
func (sink *limitedLog) take() (*os.File, error) {
	f, err := os.OpenFile(sink.path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	ok := false
	here, err := f.Stat()
	if err == nil {
		var out os.FileInfo
		if out, err = sink.out.Stat(); err == nil && !os.SameFile(here, out) {
			err = fmt.Errorf("stderr does not go to %s", sink.path)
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
func (sink *limitedLog) rotate(size int64) error {
	start := int64(0) // everything, so that a reader finds its place again
	if size > 2*sink.limit {
		// After errors. FILE.1 has a limit too.
		start = size - sink.limit
		b := make([]byte, 64<<10)
		n, _ := sink.f.ReadAt(b, start)
		if n := int64(bytes.IndexByte(b[:n], '\n') + 1); start+n < size { // not behind the only line
			start += n
		}
	}
	old, err := os.OpenFile(sink.path+".1", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(old, io.NewSectionReader(sink.f, start, 2*sink.limit))
	if err == nil {
		err = old.Sync()
	}
	if err = errors.Join(err, old.Close()); err != nil {
		// Such as a full disk. A part would look like older lines.
		return errors.Join(err, os.Remove(old.Name()))
	}
	return sink.f.Truncate(0)
}

// coverPasswords masks URL passwords and auth header values in desktop logs.
// Keep regexp out of minimal daemon builds. Scan the original bytes so that
// masking one credential never changes how the next one is parsed.
func coverPasswords(b []byte) []byte {
	var out []byte
	mask := func(start, end int) {
		if out == nil {
			out = bytes.Clone(b)
		}
		for i := start; i < end; i++ {
			out[i] = '*'
		}
	}

	// Go percent-encodes '/' and '@' in userinfo.
	const invalid = " \t\n\f\r/\"@"
	for pos := 0; ; {
		i := bytes.Index(b[pos:], []byte("://"))
		if i < 0 {
			break
		}
		pos += i + 3
		sep := bytes.IndexAny(b[pos:], invalid+":")
		if sep < 0 || b[pos+sep] != ':' {
			continue
		}
		start := pos + sep + 1
		end := bytes.IndexAny(b[start:], invalid)
		if end >= 0 && b[start+end] == '@' {
			mask(start, start+end)
			pos = start + end + 1
		}
	}
	const auth = `(auth "`
	for pos := 0; ; {
		i := bytes.Index(b[pos:], []byte(auth))
		if i < 0 {
			break
		}
		pos += i + len(auth)
		start := pos
		for start < len(b) {
			c := b[start]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
				break
			}
			start++
		}
		if start == pos || start == len(b) || b[start] != ' ' {
			continue
		}
		start++
		end := bytes.IndexAny(b[start:], "\"\n")
		if end > 0 && b[start+end] == '"' {
			mask(start, start+end)
			pos = start + end + 1
		}
	}
	if out == nil {
		return b
	}
	return out
}
