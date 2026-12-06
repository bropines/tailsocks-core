// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package lanaddr

import (
	"encoding/json"
	"errors"
	"runtime"
	"slices"
	"testing"
	"time"
)

// Each way in which the clocks can go on differently looks like sleep,
// whichever of them stops.
func TestClocksAgree(t *testing.T) {
	const s, hour = time.Second, time.Hour
	start := Clocks{5 * hour, 9 * hour, 1000 * hour}
	for _, tt := range []struct {
		name string
		by   []time.Duration
		ok   bool
	}{
		{"nothing", []time.Duration{0, 0, 0}, true},
		{"awake", []time.Duration{hour, hour, hour}, true},
		{"the time of reading them", []time.Duration{s, s + s/10, s}, true},
		{"sleep", []time.Duration{0, 5 * s, 5 * s}, false},
		{"a short sleep after a long time", []time.Duration{100 * hour, 100*hour + 2*s, 100*hour + 2*s}, false},
		{"sleep that only the wall clock counts", []time.Duration{0, 0, 5 * s}, false},
		{"sleep that only the wall clock does not count", []time.Duration{5 * s, 5 * s, 0}, false},
		{"a time server makes the wall clock faster", []time.Duration{hour, hour, hour + 3*s}, true},
		{"and slower", []time.Duration{hour, hour, hour - 3*s}, true},
		{"the wall clock is set", []time.Duration{hour, hour, hour + 60*s}, false},
		{"and set back", []time.Duration{hour, hour, -hour}, false},
		{"a new start", []time.Duration{-4 * hour, -4 * hour, hour}, false},
		{"all went back", []time.Duration{-s, -s, -s}, false},
	} {
		now := slices.Clone(start)
		for i, by := range tt.by {
			now[i] += by
		}
		if err := start.Agree(now); (err == nil) != tt.ok || err != nil && !errors.Is(err, ErrSlept) {
			t.Errorf("%s: %v", tt.name, err)
		}
		// With two clocks, as on macOS, only what they show counts.
		two := tt.ok || tt.by[0] == tt.by[1] && tt.by[0] >= 0
		if err := start[:2].Agree(now[:2]); (err == nil) != two {
			t.Errorf("%s, two clocks: %v", tt.name, err)
		}
	}
	for _, bad := range []Clocks{nil, {}, {1}, start[:2], {1, 2, 3, 4}} {
		for _, err := range []error{start.Agree(bad), bad.Agree(start)} {
			if err == nil || errors.Is(err, ErrSlept) {
				t.Errorf("%v: %v", bad, err)
			}
		}
	}
}

// If something comes in between, they are read again.
func TestReadClocks(t *testing.T) {
	now, reads := Clocks{0, 0}, 0
	var steps []time.Duration
	read := func() (Clocks, error) {
		if reads < len(steps) {
			now[0] += steps[reads]
			now[1] += steps[reads]
		}
		reads++
		return slices.Clone(now), nil
	}
	steps = []time.Duration{0, time.Second, 0, time.Millisecond}
	if c, err := readClocks(read); err != nil || reads != 4 || c[0] != time.Second {
		t.Errorf("%v, %v, read %d times", c, err, reads)
	}
	steps, reads = slices.Repeat([]time.Duration{time.Second}, 100), 0
	if c, err := readClocks(read); err == nil {
		t.Errorf("never at the same time: %v", c)
	}
	failed := errors.New("no such clock")
	if _, err := readClocks(func() (Clocks, error) { return nil, failed }); !errors.Is(err, failed) {
		t.Errorf("an error: %v", err)
	}
	if c, err := readClocks(func() (Clocks, error) { return Clocks{1}, nil }); err == nil {
		t.Errorf("one clock: %v", c)
	}
}

// The clocks of this computer can be read, agree, and survive being sent.
func TestSystemClocks(t *testing.T) {
	if !slices.Contains([]string{"darwin", "linux", "windows"}, runtime.GOOS) {
		t.Skip("this system is not supported")
	}
	first, err := ReadClocks()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(first)
	var sent Clocks
	if err = errors.Join(err, json.Unmarshal(b, &sent)); err != nil || !slices.Equal(sent, first) {
		t.Fatalf("%s: %v, %v", b, sent, err)
	}
	time.Sleep(20 * time.Millisecond)
	now, err := ReadClocks()
	if err != nil {
		t.Fatal(err)
	}
	if err := sent.Agree(now); err != nil {
		t.Errorf("%v, then %v: %v", sent, now, err)
	}
	if most, all := sent.advanced(now); most < 15*time.Millisecond {
		t.Errorf("they do not go on: %v", all)
	}
}
