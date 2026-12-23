// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// update-pr reaches its own code, exits UNKNOWN (11) on a diff it cannot
// read, and exits 2 on arguments it does not accept.
func TestUpdatePRCommand(t *testing.T) {
	root := t.TempDir()
	diff := filepath.Join(t.TempDir(), "d.diff")
	if err := os.WriteFile(diff, []byte("not a diff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		args []string
		want int
	}{
		"unreadable":   {[]string{"--diff", diff, "--root", root}, 11},
		"no diff":      {[]string{"--root", root}, 2},
		"no root":      {[]string{"--diff", diff}, 2},
		"missing file": {[]string{"--diff", diff + ".none", "--root", root}, 2},
		"escape":       {[]string{"--diff", diff, "--root", root, "--path", "../x"}, 2},
		"unknown flag": {[]string{"--diff", diff, "--root", root, "--now", "x"}, 2},
		"extra":        {[]string{"--diff", diff, "--root", root, "x"}, 2},
	} {
		var stdout, stderr bytes.Buffer
		got := run(context.Background(), append([]string{"update-pr"}, c.args...), &stdout, &stderr)
		if got != c.want {
			t.Errorf("%s: exit %d, want %d: %s %s", name, got, c.want, stdout.String(), stderr.String())
		}
		if c.want == 11 && (!strings.HasPrefix(stdout.String(), "Prufyx update check: UNKNOWN") || strings.Count(stdout.String(), "\n") != 1) {
			t.Errorf("%s: %q", name, stdout.String())
		}
	}
}
