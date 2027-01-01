// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

import (
	"syscall"
	"testing"
)

// Harden turns off core files and the dumpable flag.
func TestHardenDisablesCoreDumps(t *testing.T) {
	if err := Harden(); err != nil {
		t.Fatal(err)
	}
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &lim); err != nil || lim.Cur != 0 || lim.Max != 0 {
		t.Fatalf("core limit %+v %v", lim, err)
	}
	r, _, errno := syscall.Syscall(syscall.SYS_PRCTL, 3, 0, 0) // PR_GET_DUMPABLE
	if errno != 0 || r != 0 {
		t.Fatalf("dumpable %d %v", r, errno)
	}
}
