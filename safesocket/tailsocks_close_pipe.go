// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package safesocket

import (
	"fmt"
	"net"
	"time"
)

const (
	closePipeAgain = 100 * time.Millisecond
	closePipeTries = 50
)

// ClosePipeListener closes a listener from go-winio's ListenPipe, whose Close
// alone can wait forever. Close gives its routine one signal and waits for its
// end. If the routine gets it while it waits for a client, and that wait ends
// with another error than expected, such as for a client that has just left,
// the signal is lost. Another Close gives it another one, and the end of the
// routine ends all of them. Microsoft's go-winio is fixed, this fork is not.
//
// If that does not help either, the listener may still be open, and this
// returns an error. It compiles everywhere so that its test does too.
// (TailSocks desktop)
func ClosePipeListener(ln net.Listener) error {
	done := make(chan error, closePipeTries) // nobody waits to send
	for range closePipeTries {
		go func() { done <- ln.Close() }()
		select {
		case err := <-done:
			return err
		case <-time.After(closePipeAgain):
		}
	}
	return fmt.Errorf("the named pipe did not close in %v and may still be open", closePipeTries*closePipeAgain)
}
