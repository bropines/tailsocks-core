// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows/registry"
	"tailscale.com/util/winutil"
)

// TailSocks: our NRPT rules have random IDs, and the list of them in our
// registry key is the only way to tell them from somebody else's. So a list
// that cannot be read is an error, never an empty list: the next change would
// overwrite it, and nothing could find the rules any more.

// nrptRoot holds all keys of the NRPT and our list. Tests replace it.
var nrptRoot = registry.LOCAL_MACHINE

// savedRuleIDs returns nil without an error if there is no list.
func savedRuleIDs() ([]string, error) {
	key, err := registry.OpenKey(nrptRoot, winutil.RegBase, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("opening %q: %w", winutil.RegBase, err)
	}
	defer key.Close()
	ids, _, err := key.GetStringsValue(nrptRuleIDValueName)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s in %q: %w", nrptRuleIDValueName, winutil.RegBase, err)
	}
	return ids, nil
}

func saveRuleIDs(ids []string) error {
	key, _, err := registry.CreateKey(nrptRoot, winutil.RegBase, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("opening %q: %w", winutil.RegBase, err)
	}
	defer key.Close()
	return key.SetStringsValue(nrptRuleIDValueName, ids)
}

func forgetRuleIDs() error {
	key, err := registry.OpenKey(nrptRoot, winutil.RegBase, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("opening %q: %w", winutil.RegBase, err)
	}
	defer key.Close()
	return delValue(key, nrptRuleIDValueName)
}
