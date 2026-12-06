// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localapi

// TailSocks desktop: edits with a condition, see ipn/tailsocks_prefs_if.go.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"tailscale.com/ipn"
)

// prefsIf reads the condition of r, nil without one. With one, the answer
// says that it is checked, whatever comes.
func prefsIf(w http.ResponseWriter, r *http.Request) (*ipn.PrefsIf, error) {
	text := r.Header.Get(ipn.PrefsIfHeader)
	if text == "" {
		return nil, nil
	}
	cond := new(ipn.PrefsIf)
	if err := json.Unmarshal([]byte(text), cond); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", ipn.PrefsIfHeader, err)
	}
	w.Header().Set(ipn.PrefsIfAnswer, "checked")
	return cond, nil
}

// prefsIfStatus is the status of a refusal: 412 if the condition does not
// hold, otherwise the one given.
func prefsIfStatus(err error, otherwise int) int {
	if errors.Is(err, ipn.ErrPrefsChanged) {
		return http.StatusPreconditionFailed
	}
	return otherwise
}
