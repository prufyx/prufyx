// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package botsigner

import "errors"

// SpawnPTY has no implementation off linux: the supervisor does not run there.
func SpawnPTY(ChildSpec) (ChildProc, error) {
	return nil, errors.New("the supervisor child needs linux")
}
