// SPDX-License-Identifier: AGPL-3.0-only

// Command prufyx-bot-signer is the root-owned signing helper of the approval
// bots. See tools/bot-signer/README.md.
package main

import (
	"fmt"
	"os"

	"github.com/prufyx/prufyx/cli/internal/maintainer/botsigner"
)

func main() {
	if err := botsigner.Harden(); err != nil {
		fmt.Fprintln(os.Stderr, "prufyx-bot-signer: refused:", err)
		os.Exit(1)
	}
	os.Exit(botsigner.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, botsigner.ProductionEnv()))
}
