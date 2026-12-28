// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"errors"
	"fmt"

	"tailscale.com/feature"
	"tailscale.com/types/logger"
)

// HookCleanUpRules removes the DNS rules that a crashed tailscaled of ours left
// in the system. It needs neither the adapter nor the network. It is set on
// Windows only. Upstream's CleanUp cannot do it there: it gets the name of the
// adapter where NewOSConfigurator needs its GUID, and the adapter is gone.
//
// The caller must know that our TUN tailscaled does not run. Without its rules
// a running one leaks DNS questions past the exit node. So only --cleanup may
// call this, never the start of a tailscaled, which may be a proxy.
var HookCleanUpRules feature.Hook[func(logger.Logf) error]

// ownRules is the part of the system that cleanUpOwnRules changes.
type ownRules interface {
	ids() ([]string, error) // nil, nil: there is no list
	remove(id string) error // nil if the rule is already gone
	apply() error           // makes the system notice the change
	forget() error          // deletes the list
}

// cleanUpOwnRules removes the rules in our list and nothing else. The list
// goes last and only after everything worked, so that after an error the next
// cleanup does all of it again.
func cleanUpOwnRules(logf logger.Logf, r ownRules) error {
	ids, err := r.ids()
	if err != nil {
		return fmt.Errorf("the list of our DNS rules: %w", err)
	}
	if len(ids) == 0 {
		logf("cleanup: there are no DNS rules of ours")
		return nil
	}
	var errs []error
	for _, id := range ids {
		if err := r.remove(id); err != nil {
			errs = append(errs, fmt.Errorf("removing our DNS rule %s: %w", id, err))
		}
	}
	if err := r.apply(); err != nil { // also for the rules that were removed
		errs = append(errs, fmt.Errorf("applying the change of our DNS rules: %w", err))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if err := r.forget(); err != nil {
		return fmt.Errorf("our DNS rules are removed, but not their list: %w", err)
	}
	logf("cleanup: removed our DNS rules: %d", len(ids))
	return nil
}
