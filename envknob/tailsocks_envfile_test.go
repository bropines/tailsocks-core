// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package envknob

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"tailscale.com/tsconst"
)

// Another user can put files in ProgramData, so none of them is read.
func TestEnvFileOnWindows(t *testing.T) {
	programs, data := t.TempDir(), t.TempDir()
	t.Setenv("ProgramFiles", programs)
	t.Setenv("ProgramData", data)
	want := []string{filepath.Join(programs, tsconst.OwnName, "tailscaled-env.txt")}
	if got := getPlatformEnvFiles("windows"); !slices.Equal(got, want) {
		t.Errorf("the files are %q, want %q", got, want)
	}
	for _, dir := range []string{"", "programs"} {
		t.Setenv("ProgramFiles", dir)
		if got := getPlatformEnvFiles("windows"); len(got) != 0 {
			t.Errorf("with ProgramFiles=%q the files are %q", dir, got)
		}
	}
}

// The same with files, only on Windows. The one of the administrator is the
// control.
func TestEnvFileIsRead(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("NOT CHECKED: this is not Windows")
	}
	programs, data := t.TempDir(), t.TempDir()
	t.Setenv("ProgramFiles", programs)
	t.Setenv("ProgramData", data)
	t.Setenv("TS_DEBUG_ENV_FILE", "")
	const name = "TS_TEST_TAILSOCKS_ENV_FILE"
	defer Setenv(name, "")
	for _, f := range []struct{ dir, text, want string }{{data, "another user", ""}, {programs, "administrator", "administrator"}} {
		dir := filepath.Join(f.dir, tsconst.OwnName)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "tailscaled-env.txt"), []byte(name+"="+f.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ApplyDiskConfig(); err != nil {
			t.Error(err)
		}
		if got := os.Getenv(name); got != f.want {
			t.Errorf("after the file in %s the value is %q, want %q", f.dir, got, f.want)
		}
	}
}
