// SPDX-License-Identifier: AGPL-3.0-only

// Command prufyx-signer signs the knowledge feed and does nothing else: it
// makes the targets, snapshot and timestamp metadata itself from the target
// files and signs them with the three online role keys.
//
// It is the only program meant to run beside those keys. It reads no TUF
// metadata of anyone else, uses no network and runs no other program. Its
// imports are counted by a test: of this module it has only
// internal/maintainer/tufrole, so neither the engine nor the embedded knowledge
// is part of it.
//
// The one hostile input is the targets directory. Everything in it is bounded
// and checked before the first key is opened, and nothing is written unless all
// three signatures verify against the pinned root.
//
// The key files and their passphrase come from the environment variables
// TARGETS_KEY, SNAPSHOT_KEY, TIMESTAMP_KEY and PASSPHRASE.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

const usage = "usage: prufyx-signer --targets-dir ABS --root ABS --root-digest sha256:... --number N --run-attempt 1 --expires UTC --output-dir ABS (keys: TARGETS_KEY, SNAPSHOT_KEY, TIMESTAMP_KEY, PASSPHRASE in the environment)"

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	var o options
	flags := flag.NewFlagSet("prufyx-signer", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&o.targetsDir, "targets-dir", "", "directory holding only the index and the project targets")
	flags.StringVar(&o.root, "root", "", "signed public TUF root")
	flags.StringVar(&o.rootDigest, "root-digest", "", "expected root SHA-256")
	flags.StringVar(&o.number, "number", "", "TUF version of all three roles and index revision")
	flags.StringVar(&o.runAttempt, "run-attempt", "", "run attempt; only 1 signs")
	flags.StringVar(&o.expires, "expires", "", "latest expiry asked for, exact UTC RFC3339")
	flags.StringVar(&o.outputDir, "output-dir", "", "new directory for the three signed files")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	result, err := sign(o, getenv, clock())
	if err != nil {
		fmt.Fprintln(stderr, "prufyx-signer: refused: "+err.Error())
		return 2
	}
	if _, err := fmt.Fprintln(stdout, result); err != nil {
		return 2
	}
	return 0
}
