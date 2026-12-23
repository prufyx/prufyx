// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/prufyx/prufyx/cli/internal/communityapp"
	"github.com/prufyx/prufyx/cli/internal/updatepr"
)

const updatePRUsage = "usage: prufyx update-pr --diff FILE --root BASE_TREE [--config FILE] [--path PATH]..."

// runUpdatePR answers one update pull request from its diff and the base
// revision's files: exit 0 pass, 10 blocked, 11 unknown, 2 usage, 3
// knowledge integrity failure.
func runUpdatePR(args []string, stdout, stderr io.Writer) int {
	var diffPath string
	var options updatepr.Options
	flags := flag.NewFlagSet("update-pr", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&diffPath, "diff", "", "")
	flags.StringVar(&options.Root, "root", "", "")
	flags.StringVar(&options.Config, "config", "", "")
	flags.Func("path", "", func(value string) error {
		options.Paths = append(options.Paths, value)
		return nil
	})
	usage := func(message string) int {
		fmt.Fprintf(stderr, "prufyx: %s\n%s\n", message, updatePRUsage)
		return communityapp.ExitUsage
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || diffPath == "" || options.Root == "" {
		return usage("arguments not accepted")
	}
	file, err := os.Open(diffPath)
	if err != nil {
		return usage("the diff file cannot be read")
	}
	defer file.Close()
	// One byte over the bound, so that a larger diff is refused, not cut.
	diff, err := io.ReadAll(io.LimitReader(file, updatepr.MaxDiffBytes+1))
	if err != nil {
		return usage("the diff file cannot be read")
	}
	answer, err := updatepr.Decide(diff, options)
	if errors.Is(err, updatepr.ErrPath) {
		return usage(err.Error())
	}
	if err != nil {
		fmt.Fprintln(stderr, "prufyx: knowledge integrity failure")
		return communityapp.ExitIntegrity
	}
	for _, line := range answer.Lines {
		if _, err := fmt.Fprintln(stdout, line); err != nil {
			return communityapp.ExitIntegrity
		}
	}
	return answer.ExitCode()
}
