// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// geteuid is a seam of the export command.
var geteuid = os.Geteuid

// ExportTreeMain writes the tree of one commit with the gate's own export. It
// runs as the dropped uid, never as root, because the object store belongs to
// that uid and was made by git under it. The one error line holds no input.
func ExportTreeMain(args []string, stderr io.Writer) int {
	refuse := func() int {
		fmt.Fprintln(stderr, "export-tree: refused")
		return 1
	}
	if len(args) != 3 || geteuid() == 0 || !filepath.IsAbs(args[0]) || filepath.Clean(args[0]) != args[0] ||
		!filepath.IsAbs(args[2]) || filepath.Clean(args[2]) != args[2] {
		return refuse()
	}
	if knowledgegate.Export(context.Background(), knowledgegate.ExportOptions{GitDir: args[0], Commit: args[1], Out: args[2]}) != nil {
		return refuse()
	}
	return 0
}
