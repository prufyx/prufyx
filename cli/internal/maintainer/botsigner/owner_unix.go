// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package botsigner

import (
	"io/fs"
	"os/exec"
	"syscall"
)

// setCredentials makes the command run under the given numeric user and
// group, with no supplementary groups.
func setCredentials(cmd *exec.Cmd, uid, gid uint32) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}}
	return nil
}

// noFollow makes an open refuse a symbolic link as the last path element.
const noFollow = syscall.O_NOFOLLOW

// fileOwner is the production owner check: the numeric owner of a file as the
// kernel reports it. false means the owner could not be read (refused).
func fileOwner(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return st.Uid, true
}
