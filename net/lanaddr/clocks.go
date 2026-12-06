// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package lanaddr

import (
	"errors"
	"fmt"
	"time"
)

// Clocks are readings of several clocks of the system at one moment. Some of
// them stop while this computer sleeps and others do not, so after a sleep
// they have not gone on by the same time. What the first two are is in the
// file of each system. Nobody can set them. The third one, if it is there, is
// the wall clock.
//
// On macOS its documentation says what the two clocks do, and that is enough.
// For Linux and Windows that was not found in any source at hand when this
// was written, so the wall clock is compared too, and every two of them must
// agree. If one cannot be read, that is an error. Both close the proxies. A
// time server that changes the speed of the wall clock is allowed for, but
// setting it by more than that looks like sleep.
//
// Go's own monotonic clock would not do: on Windows it is InterruptTime
// (runtime.nanotime1), and Go's source does not say what that does in sleep.
//
// This does not notice:
//
//   - Sleep that all the clocks count, or none of them. A virtual machine that
//     its host pauses may be like that until its wall clock is corrected, and
//     on Windows perhaps Modern Standby.
//   - Sleep of less than clockLimit. Without a check in between, the wall
//     clock alone also misses up to clockRate of the time since the last one.
//   - Another network without any sleep, with the same address and interface.
type Clocks []time.Duration

const (
	clockLimit = time.Second
	clockRate  = 1000 // the wall clock may be wrong by a thousandth

	// How long reading all of them may take, at most.
	clockSpread = 100 * time.Millisecond
)

// ReadClocks reads all clocks of this system.
func ReadClocks() (Clocks, error) { return readClocks(systemClocks) }

func readClocks(read func() (Clocks, error)) (Clocks, error) {
	for range 10 {
		c, err := read()
		if err != nil {
			return nil, err
		}
		again, err := read()
		if err != nil {
			return nil, err
		}
		if err := c.check(again); err != nil {
			return nil, err
		}
		// The second reading began after the first one had ended. So if this
		// is short, nothing came in between the clocks of the first one.
		if most, _ := c.advanced(again); most < clockSpread {
			return c, nil
		}
	}
	return nil, errors.New("the system's clocks cannot be read at the same time")
}

func (c Clocks) check(now Clocks) error {
	if len(c) < 2 || len(c) > 3 || len(c) != len(now) {
		return errors.New("these are not the clocks of this system")
	}
	return nil
}

// advanced returns by how much the clocks have gone on.
func (c Clocks) advanced(now Clocks) (most time.Duration, all []time.Duration) {
	for i := range c {
		d := now[i] - c[i]
		all = append(all, d)
		most = max(most, d)
	}
	return most, all
}

// ErrSlept is wrapped by the errors of [Clocks.Agree] if the clocks do not
// agree.
var ErrSlept = errors.New("this computer was asleep, or its clock was set")

// Agree returns an error if the clocks have not all gone on by the same time
// until now, or if that is not known.
func (c Clocks) Agree(now Clocks) error {
	if err := c.check(now); err != nil {
		return err
	}
	most, all := c.advanced(now)
	for i := range all {
		for j := range i {
			limit := clockLimit
			if i == 2 { // the wall clock
				limit += most / clockRate
			}
			if diff := (all[i] - all[j]).Abs(); diff > limit {
				return fmt.Errorf("%w: %v", ErrSlept, diff.Round(time.Millisecond))
			}
		}
	}
	for _, d := range all[:2] {
		if d < 0 { // they never go back, except with a new start
			return ErrSlept
		}
	}
	return nil
}
