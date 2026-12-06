// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipn

// TailSocks desktop: an edit of the prefs that is made only if the settings
// that it depends on are still what the client has read. A client that reads
// the prefs, decides, and then writes can otherwise change what another
// client has changed in between. The check and the edit are one step under
// the backend's lock.
//
// The condition comes in the header PrefsIfHeader (JSON of PrefsIf) of
// PATCH /localapi/v0/prefs and POST /localapi/v0/set-use-exit-node-enabled.
// A tailscaled that knows it answers with the header PrefsIfAnswer, also when
// it refuses. An older one ignores the header and makes the edit anyway: the
// client sees that from the missing answer header.

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"tailscale.com/tailcfg"
)

const (
	// PrefsIfHeader carries the condition.
	PrefsIfHeader = "Tailsocks-Prefs-If"
	// PrefsIfAnswer is "checked" in every answer to a request with a
	// condition, from a tailscaled that has checked it.
	PrefsIfAnswer = "Tailsocks-Prefs-If-Checked"
)

// ErrPrefsChanged is the refusal of an edit whose condition does not hold.
// Nothing was changed then. Over LocalAPI it is status 412 with this text at
// the start of the error.
var ErrPrefsChanged = errors.New("tailsocks-prefs-changed: the settings are not what the condition says, nothing was changed")

// PrefsIf is the condition. Every field of Prefs whose mask is set must be
// equal to the current one. Empty Profile and Node are not checked.
type PrefsIf struct {
	Profile ProfileID            `json:",omitempty"`
	Node    tailcfg.StableNodeID `json:",omitempty"`
	Prefs   MaskedPrefs
}

// Check says why the condition does not hold, wrapping ErrPrefsChanged, or
// nil. A nil condition always holds.
func (c *PrefsIf) Check(profile ProfileID, node tailcfg.StableNodeID, now PrefsView) error {
	if c == nil {
		return nil
	}
	var differ []string
	if c.Profile != "" && c.Profile != profile {
		differ = append(differ, "profile")
	}
	if c.Node != "" && c.Node != node {
		differ = append(differ, "node")
	}
	if now.Valid() {
		differ = append(differ, prefsDiffer("", reflect.ValueOf(&c.Prefs.Prefs).Elem(), reflect.ValueOf(now.AsStruct()).Elem(), maskFields(reflect.ValueOf(&c.Prefs).Elem()))...)
	} else if !c.Prefs.IsEmpty() {
		differ = append(differ, "prefs")
	}
	if len(differ) == 0 {
		return nil
	}
	slices.Sort(differ)
	return fmt.Errorf("%w (%s)", ErrPrefsChanged, strings.Join(differ, ", "))
}

// prefsDiffer names the fields of want that mask has and now has otherwise.
// An empty list and none are the same.
func prefsDiffer(prefix string, want, now reflect.Value, mask map[string]reflect.Value) (out []string) {
	for n, m := range mask {
		switch m.Kind() {
		case reflect.Bool:
			if !m.Bool() {
				continue
			}
			a, b := want.FieldByName(n), now.FieldByName(n)
			if a.Kind() == reflect.Slice && a.Len() == 0 && b.Len() == 0 {
				continue
			}
			if !reflect.DeepEqual(a.Interface(), b.Interface()) {
				out = append(out, prefix+n)
			}
		case reflect.Struct:
			out = append(out, prefsDiffer(prefix+n+".", want.FieldByName(n), now.FieldByName(n), maskFields(m))...)
		}
	}
	return out
}
