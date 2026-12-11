// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"flag"
	"io"
	"path/filepath"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragescorecard"
)

// runCoverageScorecard prints the report-only scorecard of a repository
// checkout as TSV. It reads files only; the as-of date is an explicit input.
func runCoverageScorecard(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("coverage scorecard", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", ".", "repository root")
	asOfText := flags.String("as-of", "", "reference date, YYYY-MM-DD (required)")
	out := flags.String("out", "", "write the TSV to this new file instead of stdout")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *asOfText == "" {
		return &commandError{code: 2, message: "coverage scorecard: usage: --as-of YYYY-MM-DD [--root DIR] [--out FILE]"}
	}
	asOf, err := time.Parse("2006-01-02", *asOfText)
	if err != nil {
		return &commandError{code: 2, message: "coverage scorecard: --as-of is not a YYYY-MM-DD date", err: err}
	}
	abs, err := filepath.Abs(*root)
	if err != nil {
		return &commandError{code: 2, message: "coverage scorecard: root is unusable", err: err}
	}
	in, err := coveragescorecard.FromTree(abs, asOf)
	if err != nil {
		return &commandError{code: 2, message: "coverage scorecard: cannot read the inputs", err: err}
	}
	rows, err := coveragescorecard.Compute(in)
	if err != nil {
		return &commandError{code: 2, message: "coverage scorecard: input rejected", err: err}
	}
	raw := coveragescorecard.Render(rows)
	if *out != "" {
		if err := writeNewFile(filepath.Clean(*out), raw); err != nil {
			return &commandError{code: 2, message: "coverage scorecard: cannot write the file", err: err}
		}
		return nil
	}
	_, err = stdout.Write(raw)
	return err
}
