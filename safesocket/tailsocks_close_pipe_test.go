// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package safesocket

import (
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// lossyListener closes like go-winio's: each Close gives one signal and waits
// for the end. Its routine loses the first ones. (TailSocks desktop)
type lossyListener struct {
	net.Listener
	signal, done chan struct{}
}

func newLossyListener(lost int) *lossyListener {
	ln := &lossyListener{signal: make(chan struct{}), done: make(chan struct{})}
	go func() {
		for range lost + 1 {
			<-ln.signal
		}
		close(ln.done)
	}()
	return ln
}

func (ln *lossyListener) Close() error {
	select {
	case ln.signal <- struct{}{}:
		<-ln.done
	case <-ln.done:
	}
	return nil
}

func TestClosePipeListener(t *testing.T) {
	for _, lost := range []int{0, 1, 3, closePipeTries - 1} {
		synctest.Test(t, func(t *testing.T) {
			began := time.Now()
			if err := ClosePipeListener(newLossyListener(lost)); err != nil {
				t.Errorf("%d signals lost: %v", lost, err)
			}
			if took := time.Since(began); took != time.Duration(lost)*closePipeAgain {
				t.Errorf("%d signals lost: it took %v", lost, took)
			}
		})
	}
	// CONTROL: Close alone waits for as long as nobody else closes it.
	synctest.Test(t, func(t *testing.T) {
		ln, closed := newLossyListener(1), make(chan struct{})
		go func() { ln.Close(); close(closed) }()
		select {
		case <-closed:
			t.Error("one Close is enough, so this test shows nothing")
		case <-time.After(time.Hour):
		}
		ln.Close()
		<-closed
	})
	// It never waits forever, and it says that it did not work.
	synctest.Test(t, func(t *testing.T) {
		ln := newLossyListener(closePipeTries)
		began := time.Now()
		if err := ClosePipeListener(ln); err == nil {
			t.Error("no error, but the listener is open")
		}
		if took := time.Since(began); took != closePipeTries*closePipeAgain {
			t.Errorf("it took %v", took)
		}
		ln.Close()
	})
}
