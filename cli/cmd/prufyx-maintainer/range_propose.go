// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/maintainer/rangepropose"
)

const rangeProposeUsage = "range propose: usage: prufyx-maintainer range-propose --rules-repo DIR --rules-commit SHA --repos FILE|--clone-dir DIR --out DIR [--gaps FILE]"

// runRangePropose writes unreviewed version range proposals for exact-pair
// rules from local bare clones. It uses no network, takes no key or token and
// writes only into the output directory. A completed run exits 0 whatever the
// rules showed.
func runRangePropose(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("range-propose", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	rulesRepo := flags.String("rules-repo", "", "local repository holding the rule pack")
	rulesCommit := flags.String("rules-commit", "", "full commit id the rule pack is read from")
	repos := flags.String("repos", "", "projects file: subject repository, local bare clone and tags per project (JSON)")
	cloneDir := flags.String("clone-dir", "", "directory of bare clones <owner>/<repo>.git; fills in projects the projects file does not name")
	out := flags.String("out", "", "new or empty output directory outside any git work tree")
	gaps := flags.String("gaps", "", "optional file of rule ids that orders the output")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *rulesRepo == "" || *rulesCommit == "" || (*repos == "" && *cloneDir == "") || *out == "" {
		return &commandError{code: 2, message: rangeProposeUsage, err: err}
	}
	fail := func(err error) error {
		return &commandError{code: 2, message: "range propose: " + err.Error(), err: err}
	}
	// Refuse a bad output directory before doing any work.
	if _, err := rangepropose.OutputDir(*out); err != nil {
		return fail(err)
	}
	// A stale or unknown entry of the reviewed table fails the run before any work.
	declared, err := lineNeutralOptions()
	if err != nil {
		return fail(fmt.Errorf("line-neutral table: %w", err))
	}
	options := rangepropose.Options{RulesRepo: *rulesRepo, RulesCommit: *rulesCommit, ToolRevision: toolRevision(), CloneDir: *cloneDir, LineNeutralFacts: declared}
	if *repos != "" {
		raw, err := os.ReadFile(*repos)
		if err != nil {
			return fail(errors.New("projects file unreadable"))
		}
		if options.Config, err = rangepropose.DecodeConfig(raw); err != nil {
			return fail(err)
		}
	}
	if *gaps != "" {
		raw, err := os.ReadFile(*gaps)
		if err != nil {
			return fail(errors.New("gap list unreadable"))
		}
		if options.Gaps, err = rangepropose.ParseGaps(raw); err != nil {
			return fail(err)
		}
	}
	report, err := rangepropose.Run(context.Background(), options)
	if err != nil {
		return fail(err)
	}
	if err := rangepropose.Write(*out, report); err != nil {
		return fail(err)
	}
	_, err = fmt.Fprint(stdout, rangepropose.Summary(report))
	return err
}

// loadLineNeutral reads the reviewed line-neutral table, checked against the
// compiled registry. It is a variable for tests only.
var loadLineNeutral = cncfcheck.LineNeutralFacts

// lineNeutralOptions is the declaration handed to the proposer: the reviewed
// table and nothing else. The command has no flag or file that passes a list.
func lineNeutralOptions() (map[rangepropose.FactKey]bool, error) {
	facts, err := loadLineNeutral()
	if err != nil {
		return nil, err
	}
	declared := make(map[rangepropose.FactKey]bool, len(facts))
	for _, f := range facts {
		declared[rangepropose.FactKey{Component: f.Key.Component, FactID: f.Key.FactID}] = true
	}
	return declared, nil
}

// toolRevision is the commit this binary was built from, when the build
// recorded it.
func toolRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	revision, modified := "unknown", ""
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision":
			revision = s.Value
		case s.Key == "vcs.modified" && s.Value == "true":
			modified = "+modified"
		}
	}
	return revision + modified
}
