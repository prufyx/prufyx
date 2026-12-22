// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package botsigner

import (
	"errors"
	"io/fs"
	"os/exec"
)

// setCredentials cannot drop the user on this platform, so it refuses.
func setCredentials(*exec.Cmd, uint32, uint32) error { return errors.New("cannot drop the user here") }

const noFollow = 0

// fileOwner cannot read an owner on this platform, so every key is refused.
func fileOwner(fs.FileInfo) (uint32, bool) { return 0, false }
