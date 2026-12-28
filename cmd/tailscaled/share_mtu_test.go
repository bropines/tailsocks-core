// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSharePathChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hint")

	for _, tc := range []struct {
		hint string
		want uint32
	}{
		{"28116 1280", 28116<<16 | 1160}, {"28116 1500", 0}, {"28116 1359", 28116<<16 | 1239}, {"28116 1360", 0}, {"bogus", 0}, {"28116 0", 0}, {"28116 1280", 28116<<16 | 1160}, {"", 0},
	} {
		if err := os.WriteFile(path, []byte(tc.hint), 0600); err != nil {
			t.Fatal(err)
		}
		if v := loadSharePath(path); v != tc.want {
			t.Errorf("%v got %d", tc, v)
		}
	}
}
