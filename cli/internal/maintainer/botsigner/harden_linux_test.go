// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

import (
	"errors"
	"os"
	"strings"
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

// NoNewPrivs sets the flag on every thread, so no program started from any
// thread of the helper gains privilege by a setuid file. A build that links the
// C runtime cannot reach every thread and the command refuses to start then.
func TestNoNewPrivsOnEveryThread(t *testing.T) {
	err := NoNewPrivs()
	if errors.Is(err, syscall.ENOTSUP) {
		// A build that links the C runtime must refuse, and say how to fix it.
		if !strings.Contains(err.Error(), "CGO_ENABLED=0") {
			t.Fatalf("the refusal does not name the fix: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil || len(tasks) == 0 {
		t.Fatalf("task list: %v", err)
	}
	for _, task := range tasks {
		raw, err := os.ReadFile("/proc/self/task/" + task.Name() + "/status")
		if err != nil {
			continue // the thread ended
		}
		if !strings.Contains(string(raw), "\nNoNewPrivs:\t1\n") {
			t.Fatalf("thread %s has no_new_privs unset", task.Name())
		}
	}
}
