// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package exitallow

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for list, want := range map[string]string{
		"":                            "[]",
		"  ":                          "[]",
		"198.18.0.0/15":               "[198.18.0.0/15]",
		" 10.0.0.0/8 , fd00:1::/64 ":  "[10.0.0.0/8 fd00:1::/64]",
		"192.0.2.7,2001:db8::7":       "[192.0.2.7/32 2001:db8::7/128]",
		"10.0.0.0/8,10.0.0.0/8":       "[10.0.0.0/8]",
		"0.0.0.0/1":                   "[0.0.0.0/1]",
		"0.0.0.0/1,8000::/1":          "[0.0.0.0/1 8000::/1]", // half of each
		"100.64.0.0/10,100.64.0.0/16": "[100.64.0.0/10 100.64.0.0/16]",
	} {
		got, err := Parse(list)
		if err != nil || fmt.Sprint(got) != want {
			t.Errorf("Parse(%q) = %v, %v; want %s", list, got, err, want)
		}
	}
}

// Nothing of a list with a bad entry is used.
func TestParseRefuses(t *testing.T) {
	// 0.0.0.0/0 without one address, and that address.
	var split []string
	for rest := netip.MustParsePrefix("0.0.0.0/0"); rest.Bits() < 32; {
		var other netip.Prefix
		rest, other = halves(rest)
		split = append(split, other.String())
	}
	almost := strings.Join(split, ",")
	if _, err := Parse(almost); err != nil {
		t.Errorf("all but one address: %v", err)
	}
	for list, why := range map[string]string{
		"10.0.0.0/8,nonsense":      "not a network",
		"10.0.0.0/8,":              "empty",
		",":                        "empty",
		"10.0.0.0/33":              "not a network",
		"10.0.0.0/8;10.1.0.0/16":   "not a network",
		"10.0.0.0 - 10.0.0.9":      "not a network",
		"192.0.2.7/24":             "did you mean 192.0.2.0/24",
		"fe80::1%en0":              "zone",
		"fe80::%en0/64":            "not a network",
		"::ffff:10.0.0.0/104":      "IPv4",
		"::ffff:10.0.0.1":          "IPv4",
		"0.0.0.0/0":                "protect nothing",
		"::/0":                     "protect nothing",
		"192.0.2.0/24,::/0":        "protect nothing",
		"0.0.0.0/1,128.0.0.0/1":    "protect nothing",
		"8000::/1,10.0.0.0/8,::/1": "protect nothing",
		"0.0.0.0/2,10.0.0.0/8,64.0.0.0/2,128.0.0.0/2,192.0.0.0/2": "protect nothing",
		almost + ",0.0.0.0": "protect nothing",
	} {
		got, err := Parse(list)
		if err == nil || !strings.Contains(err.Error(), why) || got != nil {
			t.Errorf("Parse(%q) = %v, %v; want an error with %q", list, got, err, why)
		}
	}
}
