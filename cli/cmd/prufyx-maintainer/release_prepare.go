// SPDX-License-Identifier: AGPL-3.0-only

package main

import "io"

func releasePrepareBlockPaths() []string { return []string{"README.md"} }

func runReleasePrepare([]string, io.Writer) error {
	return &commandError{code: 1, message: "release-prepare: not implemented"}
}
