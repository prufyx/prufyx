// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package botsigner

import (
	"errors"
	"os/exec"
)

// setCredentials cannot drop the user on this platform, so it refuses.
func setCredentials(*exec.Cmd, uint32, uint32) error { return errors.New("cannot drop the user here") }
