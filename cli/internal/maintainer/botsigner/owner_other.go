// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package botsigner

import "io/fs"

const noFollow = 0

// fileOwner cannot read an owner on this platform, so every key is refused.
func fileOwner(fs.FileInfo) (uint32, bool) { return 0, false }
