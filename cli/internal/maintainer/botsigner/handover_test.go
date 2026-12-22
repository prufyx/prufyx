// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// The hand-over of a request directory to the dropped uid never follows a
// link, and the inner directory is given over before the outer one.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestHandOverOrderAndNoFollow(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	var got []string
	old := lchown
	defer func() { lchown = old }()
	lchown = func(p string, uid, gid int) error {
		got = append(got, p)
		if uid != 4242 || gid != 4343 {
			t.Fatalf("wrong owner %d:%d", uid, gid)
		}
		return nil
	}
	if err := handOver(root, home, 4242, 4343); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != home || got[1] != root {
		t.Fatalf("order %v, want home then root", got)
	}
}

func TestHandOverRefusesOnError(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	var got []string
	old := lchown
	defer func() { lchown = old }()
	lchown = func(p string, uid, gid int) error {
		got = append(got, p)
		return errors.New("denied")
	}
	if err := handOver(root, home, 1, 1); err == nil {
		t.Fatal("a failed chown was accepted")
	}
	if len(got) != 1 {
		t.Fatalf("went on after a failure: %v", got)
	}
}

func TestHandOverDoesNotFollowLink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home")
	if err := os.Symlink(target, home); err != nil {
		t.Fatal(err)
	}
	var seen []string
	old := lchown
	defer func() { lchown = old }()
	lchown = func(p string, uid, gid int) error {
		seen = append(seen, p)
		return os.Lchown(p, os.Getuid(), os.Getgid())
	}
	if err := handOver(root, home, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0] != home {
		t.Fatalf("seen %v", seen)
	}
}
