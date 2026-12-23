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
	"github.com/prufyx/prufyx/cli/internal/updaterender"
)

const updateRenderUsage = "usage: prufyx update-render-plan --diff FILE --root BASE_TREE --out DIR [--config FILE] [--to LINES] [--from LINES]" +
	" [--distribution NAME] [--repository OWNER/NAME] [--base-branch NAME] [--cluster-matches-old] [--redact]"

// runUpdateRenderPlan writes what the Action gives the runner's helm: exit 0
// with the plan files in --out, 11 with one reason line when there is no plan,
// 2 usage.
func runUpdateRenderPlan(args []string, stdout, stderr io.Writer) int {
	var diffPath string
	var o updaterender.Options
	flags := flag.NewFlagSet("update-render-plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&diffPath, "diff", "", "")
	flags.StringVar(&o.Root, "root", "", "")
	flags.StringVar(&o.Out, "out", "", "")
	flags.StringVar(&o.Config, "config", "", "")
	flags.StringVar(&o.To, "to", "", "")
	flags.StringVar(&o.From, "from", "", "")
	flags.StringVar(&o.Distribution, "distribution", "", "")
	flags.StringVar(&o.Repository, "repository", "", "")
	flags.StringVar(&o.BaseBranch, "base-branch", "", "")
	flags.BoolVar(&o.ClusterMatchesOld, "cluster-matches-old", false, "")
	flags.BoolVar(&o.Redact, "redact", false, "")
	usage := func(message string) int {
		fmt.Fprintf(stderr, "prufyx: %s\n%s\n", message, updateRenderUsage)
		return communityapp.ExitUsage
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || diffPath == "" || o.Root == "" || o.Out == "" {
		return usage("arguments not accepted")
	}
	file, err := os.Open(diffPath)
	if err != nil {
		return usage("the diff file cannot be read")
	}
	defer file.Close()
	diff, err := io.ReadAll(io.LimitReader(file, updatepr.MaxDiffBytes+1))
	if err != nil {
		return usage("the diff file cannot be read")
	}
	plan, err := updaterender.Make(diff, o)
	var none *updaterender.Unknown
	if errors.As(err, &none) {
		fmt.Fprintln(stdout, none.Reason)
		return communityapp.ExitUnknown
	}
	if err != nil || plan.Write(o.Out) != nil {
		return usage("the plan cannot be written")
	}
	return communityapp.ExitOK
}
