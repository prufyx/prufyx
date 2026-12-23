// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
	"github.com/prufyx/prufyx/cli/internal/checkchange"
	"github.com/prufyx/prufyx/cli/internal/communityapp"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

const checkChangeUsage = "usage: prufyx check-change --before DIR --after DIR [--to kubernetes=X.Y.Z] [--from kubernetes=X.Y.Z]" +
	" [--distribution NAME] [--config FILE] [--repository-url URL] [--branch NAME] [--cluster-matches-old] [--redact]" +
	" [--format text|markdown|json] [--fail-on blocked|unknown|none]"

// once is a flag that may be given one time; lines one that adds a line each
// time.
type once struct {
	value *string
	set   bool
}

func (o *once) String() string { return "" }
func (o *once) Set(value string) error {
	if o.set {
		return errors.New("given twice")
	}
	*o.value, o.set = value, true
	return nil
}

type lines struct{ value *string }

func (l lines) String() string { return "" }
func (l lines) Set(value string) error {
	*l.value += value + "\n"
	return nil
}

func runCheckChange(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	o := checkchange.Options{Format: checkchange.FormatText, FailOn: scanrun.FailOnUnknown, Version: buildidentity.Version}
	flags := flag.NewFlagSet("check-change", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	for name, value := range map[string]*string{
		"before": &o.Before, "after": &o.After, "distribution": &o.Distribution, "config": &o.Config,
		"repository-url": &o.RepositoryURL, "branch": &o.Branch, "format": &o.Format, "fail-on": &o.FailOn,
	} {
		flags.Var(&once{value: value}, name, "")
	}
	flags.Var(lines{&o.To}, "to", "")
	flags.Var(lines{&o.From}, "from", "")
	flags.BoolVar(&o.ClusterMatchesOld, "cluster-matches-old", false, "")
	flags.BoolVar(&o.Redact, "redact", false, "")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		fmt.Fprintf(stderr, "prufyx: arguments not accepted\n%s\n", checkChangeUsage)
		return communityapp.ExitUsage
	}
	return checkchange.Run(ctx, o, stdout, stderr)
}
