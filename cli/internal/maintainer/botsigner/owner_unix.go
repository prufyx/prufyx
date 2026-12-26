// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package botsigner

import (
	"os/exec"
	"syscall"
)

// setCredentials makes the command run under the given numeric user and
// group, with no supplementary groups.
func setCredentials(cmd *exec.Cmd, uid, gid uint32) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}}
	return nil
}
