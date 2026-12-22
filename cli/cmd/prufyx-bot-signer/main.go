// SPDX-License-Identifier: AGPL-3.0-only

// Command prufyx-bot-signer is the root-owned signing helper of the approval
// bots. See tools/bot-signer/README.md.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/prufyx/prufyx/cli/internal/maintainer/botsigner"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// gateFunc is the gate's own entry for the supervised admission program.
type gateFunc func(args []string, stdin io.Reader, stdout, stderr io.Writer) (bool, int)

func main() {
	// Before any key is read or any argument is looked at: no core file, not
	// dumpable, no privilege gain by a program started later.
	if err := botsigner.Harden(); err != nil {
		fmt.Fprintln(os.Stderr, "prufyx-bot-signer: refused:", err)
		os.Exit(1)
	}
	if err := botsigner.NoNewPrivs(); err != nil {
		fmt.Fprintln(os.Stderr, "prufyx-bot-signer: refused:", err)
		os.Exit(1)
	}
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, knowledgegate.SupervisedApprovalMain))
}

// run dispatches on the first words. The supervisor starts this same program,
// from a sealed copy, as the gate's admission child (approval sign-supervised)
// and as the tree export; everything else is the helper itself.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, gate gateFunc) int {
	if handled, code := gate(args, stdin, stdout, stderr); handled {
		return code
	}
	if len(args) > 0 && args[0] == "export-tree" {
		return botsigner.ExportTreeMain(args[1:], stderr)
	}
	return botsigner.Main(args, stdin, stdout, stderr, botsigner.ProductionEnv())
}
