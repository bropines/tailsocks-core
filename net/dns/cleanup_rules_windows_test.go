// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows/registry"
)

// testCleanUp runs the cleanup on the test keys, as a new process would. It
// tells nobody in the real system.
func testCleanUp(t *testing.T, notifyErr error) (notified int, err error) {
	t.Helper()
	err = cleanUpOwnRules(t.Logf, &windowsRules{
		db: &nrptRuleDatabase{logf: t.Logf},
		notify: func() error {
			notified++
			return notifyErr
		},
		flush: func() error { return nil },
	})
	return notified, err
}

func TestCleanUpAfterCrash(t *testing.T) {
	for _, tt := range []struct {
		name     string
		bases    []string
		notified int
	}{
		{"local", []string{nrptBaseLocal}, 0},
		{"GP", []string{nrptBaseLocal, nrptBaseGP}, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testNRPT(t)
			check := foreignRules(t, tt.bases...)
			if n, err := testCleanUp(t, nil); n != 0 || err != nil {
				t.Errorf("without rules of our own: told %d times, %v", n, err)
			}
			check("without rules of our own")

			ids := writeOwnRules(t, 2)
			if n, err := testCleanUp(t, nil); n != tt.notified || err != nil {
				t.Errorf("told %d times, want %d; %v", n, tt.notified, err)
			}
			for _, id := range ids {
				for _, base := range []string{nrptBaseLocal, nrptBaseGP} {
					if ruleExists(t, base, id) {
						t.Errorf("our rule %s stayed in %s", id, base)
					}
				}
			}
			if got, err := savedRuleIDs(); got != nil || err != nil {
				t.Errorf("our list stayed: %q, %v", got, err)
			}
			check("after the cleanup")
		})
	}
}

// An administrator may not tell Windows about a group policy change. The next
// cleanup, by the service, must do it, although the rules are gone by then.
func TestCleanUpTellsWindowsLater(t *testing.T) {
	testNRPT(t)
	check := foreignRules(t, nrptBaseLocal, nrptBaseGP)
	ids := writeOwnRules(t, 1)
	denied := errors.New("denied")
	if n, err := testCleanUp(t, denied); n != 1 || !errors.Is(err, denied) {
		t.Errorf("first cleanup: told %d times, %v", n, err)
	}
	if ruleExists(t, nrptBaseGP, ids[0]) {
		t.Error("the rule stayed")
	}
	if n, err := testCleanUp(t, nil); n != 1 || err != nil {
		t.Errorf("second cleanup: told %d times, %v", n, err)
	}
	if n, err := testCleanUp(t, nil); n != 0 || err != nil {
		t.Errorf("third cleanup: told %d times, %v", n, err)
	}
	check("after the cleanups")
}

func TestCleanUpErrors(t *testing.T) {
	t.Run("rule", func(t *testing.T) {
		testNRPT(t)
		check := foreignRules(t, nrptBaseLocal)
		ids := writeOwnRules(t, 2)
		// Windows does not delete a key that has a subkey.
		blocker := nrptBaseLocal + `\` + ids[0] + `\blocker`
		key, _, err := registry.CreateKey(nrptRoot, blocker, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		key.Close()
		if _, err := testCleanUp(t, nil); err == nil {
			t.Error("no error")
		}
		if !ruleExists(t, nrptBaseLocal, ids[0]) || ruleExists(t, nrptBaseLocal, ids[1]) {
			t.Error("want only the blocked rule left")
		}
		if err := registry.DeleteKey(nrptRoot, blocker); err != nil {
			t.Fatal(err)
		}
		if _, err := testCleanUp(t, nil); err != nil || ruleExists(t, nrptBaseLocal, ids[0]) {
			t.Errorf("second cleanup: %v", err)
		}
		check("after the cleanups")
	})
	t.Run("list", func(t *testing.T) {
		testNRPT(t)
		ids := writeOwnRules(t, 1)
		breakList(t)
		if _, err := testCleanUp(t, nil); err == nil || !ruleExists(t, nrptBaseLocal, ids[0]) {
			t.Errorf("want an error and the rule: %v", err)
		}
	})
}
