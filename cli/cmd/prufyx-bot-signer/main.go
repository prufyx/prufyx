// SPDX-License-Identifier: AGPL-3.0-only

// Command prufyx-bot-signer signs an admitted batch of new projects. Not
// written yet.
package main

import (
	"io"
	"os"

	"github.com/prufyx/prufyx/cli/internal/maintainer/botsigner"
)

type options struct {
	in                       botsigner.Inputs
	token                    string
	checkout, frameDir, out  string
}

func parse([]string, func(string) string) (options, error) { return options{}, nil }

func run([]string, func(string) string, *os.File, io.Writer, io.Writer) int { return 0 }

func main() { os.Exit(run(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr)) }
