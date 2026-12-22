// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// The supervisor's directories are given to the dropped uid without following
// a link.

import (
	"path/filepath"
	"testing"
)

func TestSupervisorMkdirUsesLchown(t *testing.T) {
	old := lchown
	defer func() { lchown = old }()
	var got []string
	lchown = func(p string, uid, gid int) error {
		got = append(got, p)
		if uid != 4242 || gid != 4343 {
			t.Fatalf("wrong owner %d:%d", uid, gid)
		}
		return nil
	}
	dir := filepath.Join(t.TempDir(), "home")
	s := &SupervisorImpl{DropUID: true, Uid: 4242, Gid: 4343}
	if err := s.mkdir(dir); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != dir {
		t.Fatalf("chown calls %v", got)
	}
	got = nil
	if err := (&SupervisorImpl{}).mkdir(filepath.Join(t.TempDir(), "x")); err != nil || len(got) != 0 {
		t.Fatalf("no drop must not chown: err %v, calls %v", err, got)
	}
}
