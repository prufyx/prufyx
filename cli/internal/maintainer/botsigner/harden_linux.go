// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

import (
	"errors"
	"fmt"
	"syscall"
)

// prSetDumpable is PR_SET_DUMPABLE of prctl(2).
const prSetDumpable = 4

// Harden keeps key material out of core files and out of other processes'
// reach: no core dump (RLIMIT_CORE 0) and not dumpable (so no ptrace attach or
// /proc memory read by an unprivileged user). It must run before any key is
// read; a failure is fatal for the caller.
func Harden() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		return errors.New("cannot disable core files")
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return errors.New("cannot clear the dumpable flag")
	}
	return nil
}

// prSetNoNewPrivs is PR_SET_NO_NEW_PRIVS of prctl(2).
const prSetNoNewPrivs = 38

// NoNewPrivs sets no_new_privs on every thread, so that no program started
// from any thread gains privilege through a setuid or file-capability binary.
// The flag is per thread, so the call needs the runtime's all-threads call;
// a build that links the C runtime cannot make it (ENOTSUP) and the command
// refuses to start with a message that names the fix.
func NoNewPrivs() error {
	_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0)
	if errno == syscall.ENOTSUP {
		return fmt.Errorf("this build links the C runtime and cannot set no_new_privs on every thread: build with CGO_ENABLED=0: %w", errno)
	}
	if errno != 0 {
		return fmt.Errorf("cannot set no_new_privs on every thread: %w", errno)
	}
	return nil
}
