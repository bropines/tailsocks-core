// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
)

const (
	officialRule = "{5abe529b-675b-4486-8459-25a634dacc23}"
	otherRule    = "{another VPN}"
)

// fakeRules is a system with everybody's rules. An operation in fail fails.
type fakeRules struct {
	rules map[string]bool
	list  []string
	fail  map[string]error
	calls []string
}

func (f *fakeRules) call(name string) error {
	f.calls = append(f.calls, name)
	return f.fail[name]
}

func (f *fakeRules) ids() ([]string, error) { return f.list, f.call("ids") }

func (f *fakeRules) remove(id string) error {
	if err := f.call("remove " + id); err != nil {
		return err
	}
	delete(f.rules, id)
	return nil
}

func (f *fakeRules) apply() error { return f.call("apply") }

func (f *fakeRules) forget() error {
	if err := f.call("forget"); err != nil {
		return err
	}
	f.list = nil
	return nil
}

func TestCleanUpOwnRules(t *testing.T) {
	broken := errors.New("access denied")
	tests := []struct {
		name  string
		list  []string
		fail  string
		left  []string // of our rules
		calls string
	}{
		{"two rules", []string{"a", "b"}, "", nil, "ids,remove a,remove b,apply,forget"},
		{"no list", nil, "", []string{"a", "b"}, "ids"},
		{"unreadable list", []string{"a", "b"}, "ids", []string{"a", "b"}, "ids"},
		{"one rule stays", []string{"a", "b"}, "remove a", []string{"a"}, "ids,remove a,remove b,apply"},
		{"not applied", []string{"a", "b"}, "apply", nil, "ids,remove a,remove b,apply"},
		{"list stays", []string{"a", "b"}, "forget", nil, "ids,remove a,remove b,apply,forget"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeRules{
				rules: map[string]bool{"a": true, "b": true, officialRule: true, otherRule: true},
				list:  tt.list,
				fail:  map[string]error{},
			}
			if tt.fail != "" {
				f.fail[tt.fail] = broken
			}
			err := cleanUpOwnRules(t.Logf, f)
			if tt.fail == "" && err != nil || tt.fail != "" && !errors.Is(err, broken) {
				t.Errorf("error: %v", err)
			}
			if got := strings.Join(f.calls, ","); got != tt.calls {
				t.Errorf("calls: %s, want %s", got, tt.calls)
			}
			want := append([]string{officialRule, otherRule}, tt.left...)
			slices.Sort(want)
			if got := slices.Sorted(maps.Keys(f.rules)); !slices.Equal(got, want) {
				t.Errorf("rules left: %q, want %q", got, want)
			}
			if tt.fail == "" {
				return
			}
			// The list is still there, so the next cleanup does all of it again.
			clear(f.fail)
			f.calls = nil
			if err := cleanUpOwnRules(t.Logf, f); err != nil {
				t.Errorf("second cleanup: %v", err)
			}
			if got := strings.Join(f.calls, ","); got != "ids,remove a,remove b,apply,forget" || f.rules["a"] || f.rules["b"] {
				t.Errorf("second cleanup: calls %s, rules %v", got, f.rules)
			}
		})
	}
}
