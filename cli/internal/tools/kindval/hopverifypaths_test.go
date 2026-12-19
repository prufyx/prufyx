// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Condition 12: every path argument is a regular file, read once, bounded.
// A symbolic link, a directory or a device is refused before it is read, and a
// file over its bound is refused before it is read.

func TestHopVerifyRefusesInputsThatAreNotRegularFiles(t *testing.T) {
	for _, flag := range hvInputs {
		t.Run(flag, func(t *testing.T) {
			s := newHvSetup(t)
			link := filepath.Join(s.dir, "link.json")
			if err := os.Symlink(s.flags[flag], link); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(s.dir, "dir.json")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for name, path := range map[string]string{"symbolic link": link, "directory": dir, "device": os.DevNull} {
				before := hvSnap(t, s.dir)
				s.want(nil, map[string]string{flag: path}, hvExitRefuse, "REFUSE path-not-regular")
				if !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
					t.Fatalf("%s: the command changed a file", name)
				}
			}
		})
	}
}

// A link that points at another link is a link too.
func TestHopVerifyRefusesALinkToALink(t *testing.T) {
	s := newHvSetup(t)
	first, second := filepath.Join(s.dir, "first.json"), filepath.Join(s.dir, "second.json")
	if err := os.Symlink(s.flags["--run-a"], first); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(first, second); err != nil {
		t.Fatal(err)
	}
	s.want(nil, map[string]string{"--run-a": second}, hvExitRefuse, "REFUSE path-not-regular")
}

// Bounds: 16 MiB for a run, 1 MiB for a record, and a stated bound for the
// registry, the claims file and the tooling file; a file one byte over the
// bound, or far over it, is refused by its size. The files are sparse.
func TestHopVerifyRefusesOversizedInputs(t *testing.T) {
	rows := []struct {
		flag string
		size int64
	}{
		{"--run-a", 16<<20 + 1}, {"--run-b", 16<<20 + 1}, {"--record", 1<<20 + 1},
		{"--registry", 128 << 20}, {"--claims", 128 << 20}, {"--tooling", 128 << 20},
	}
	for _, row := range rows {
		t.Run(row.flag, func(t *testing.T) {
			s := newHvSetup(t)
			big := filepath.Join(s.dir, "big.json")
			f, err := os.Create(big)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Truncate(row.size); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadDir(s.dir)
			if err != nil {
				t.Fatal(err)
			}
			s.want(nil, map[string]string{row.flag: big}, hvExitRefuse, "REFUSE input-too-large")
			if after, err := os.ReadDir(s.dir); err != nil || len(after) != len(before) {
				t.Fatalf("the command created or removed a file: %v", err)
			}
		})
	}
}
