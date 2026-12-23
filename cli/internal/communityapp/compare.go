// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/rendercompare"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

const compareUsage = "Usage: prufyx " + compareCommand + " --old FILE|DIR --new FILE|DIR --to kubernetes=X.Y.Z [--old-again FILE|DIR] [--cluster-matches-old]" +
	" [--rendered-for X.Y] [--format human|json|markdown] [--redact] [--fail-on blocked|unknown|none]" +
	" [--renders-include-crds] [--current-kubernetes 1.N] [--distribution NAME]"

var (
	kubernetesMinor = regexp.MustCompile(`^1\.(0|[1-9][0-9]?)$`)
	// kubernetesStep is the value of --to; its groups are the version and the
	// minor.
	kubernetesStep = regexp.MustCompile(`^kubernetes=((1\.(?:0|[1-9][0-9]?))\.(?:0|[1-9][0-9]{0,2}))$`)
)

// compare runs the comparison of two renders. It exits ExitBlocked on a
// BLOCKED finding and ExitUnknown otherwise; only --fail-on turns one of the
// two into ExitOK, and says so on standard error.
func (r runtime) compare(args []string) int {
	var in rendercompare.Input
	var oldPath, newPath, againPath, to, format, failOn string
	fs := flag.NewFlagSet(compareCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&oldPath, "old", "", "render of the installed version")
	fs.StringVar(&newPath, "new", "", "render of the proposed version")
	fs.StringVar(&againPath, "old-again", "", "second render of the installed version")
	fs.StringVar(&to, "to", "", "kubernetes=X.Y.Z")
	fs.StringVar(&in.RenderedFor, "rendered-for", "", "Kubernetes minor the renders were made for")
	fs.StringVar(&format, "format", rendercompare.FormatHuman, "human, json or markdown")
	fs.StringVar(&failOn, "fail-on", scanrun.FailOnUnknown, "blocked, unknown or none")
	fs.BoolVar(&in.Redact, "redact", false, "replace names and paths with digests")
	fs.BoolVar(&in.ClusterMatchesOld, "cluster-matches-old", false, "the cluster holds what the old render shows")
	fs.BoolVar(&in.CRDsIncluded, "renders-include-crds", false, "the renders hold the crds/ folder")
	fs.StringVar(&in.CurrentKubernetes, "current-kubernetes", "", "Kubernetes minor the cluster runs now")
	fs.StringVar(&in.Distribution, "distribution", "", "distribution of the cluster")
	if duplicateFlags(args) || fs.Parse(args) != nil || fs.NArg() != 0 || oldPath == "" || newPath == "" {
		return r.usage(compareUsage)
	}
	step := kubernetesStep.FindStringSubmatch(to)
	renderedForGiven := false
	fs.Visit(func(f *flag.Flag) { renderedForGiven = renderedForGiven || f.Name == "rendered-for" })
	if step == nil ||
		(renderedForGiven && !kubernetesMinor.MatchString(in.RenderedFor)) ||
		!slices.Contains([]string{rendercompare.FormatHuman, rendercompare.FormatMarkdown, rendercompare.FormatJSON}, format) ||
		!slices.Contains([]string{scanrun.FailOnBlocked, scanrun.FailOnUnknown, scanrun.FailOnNone}, failOn) ||
		(in.Distribution != "" && !scanconfig.ValidDistribution(in.Distribution)) {
		return r.usage(compareUsage)
	}
	in.To, in.Target = step[1], step[2]
	if in.CurrentKubernetes != "" && (!kubernetesMinor.MatchString(in.CurrentKubernetes) || minorOf(in.CurrentKubernetes) > minorOf(in.Target)) {
		return r.usage(compareUsage)
	}
	// People with fixed files have no second render: the old side may be given
	// again, and the report says that it was.
	in.OldTwice = againPath != "" && sameFile(oldPath, againPath)
	for _, input := range []struct {
		flag, path string
		into       func(rendercompare.Side)
	}{
		{"--old", oldPath, func(s rendercompare.Side) { in.Old = s }},
		{"--old-again", againPath, func(s rendercompare.Side) { in.OldAgain = &s }},
		{"--new", newPath, func(s rendercompare.Side) { in.New = s }},
	} {
		if input.path == "" {
			continue
		}
		side, err := rendercompare.ReadSide(input.path)
		if err != nil {
			return r.usage(compareInputMessage(input.flag, err, in.Redact))
		}
		input.into(side)
	}
	in.Scan = scanrun.Options{Clock: compareClock, AutoLocalDB: true, PinnedRoot: pinnedRootDigest, CompareEmbedded: scanCompareEmbedded, OpenStore: scanOpenStore, ExpiredRoot: scanExpiredRoot}
	result, err := rendercompare.Compare(in)
	if errors.Is(err, rendercompare.ErrInput) {
		return r.usage(err.Error())
	}
	if err != nil {
		return r.scanError(err)
	}
	output, err := rendercompare.Render(result.Report, format)
	if err != nil {
		return r.fail("report integrity failure", ExitIntegrity)
	}
	if _, err := r.stdout.Write(output); err != nil {
		return ExitIntegrity
	}
	for _, note := range []string{result.Scan.KnowledgeSource, result.Scan.KnowledgeNote, result.Scan.KnowledgeAge} {
		if note = strings.TrimSpace(note); note != "" {
			fmt.Fprintln(r.stderr, "prufyx: "+note)
		}
	}
	verdict := ExitUnknown
	if result.Report.Blocked() {
		verdict = ExitBlocked
	}
	// The policy of --fail-on is the one of scan.
	lowered := failOn == scanrun.FailOnNone || (failOn == scanrun.FailOnBlocked && verdict == ExitUnknown)
	if result.NotServed || !lowered {
		return verdict
	}
	fmt.Fprintf(r.stderr, "prufyx: note: verdict %s (exit %d) reported as exit %d by --fail-on %s; this is not a PASS\n", result.Report.Verdict, verdict, ExitOK, failOn)
	return ExitOK
}

// compareInputMessage words a side that cannot be read. Under --redact no path
// and nothing of the file is printed.
func compareInputMessage(name string, err error, redact bool) string {
	if !redact {
		return name + ": " + err.Error()
	}
	cause := "it cannot be read"
	switch {
	case errors.Is(err, intake.ErrLimit):
		cause = "a size or count limit is exceeded"
	case errors.Is(err, intake.ErrPermissions):
		cause = "a file is writable by group or other"
	}
	return name + " is not accepted: " + cause
}

// minorOf is the minor number of a checked "1.N".
func minorOf(version string) int {
	minor, _ := strconv.Atoi(strings.TrimPrefix(version, "1."))
	return minor
}

func sameFile(a, b string) bool {
	first, errFirst := os.Stat(a)
	second, errSecond := os.Stat(b)
	return errFirst == nil && errSecond == nil && os.SameFile(first, second)
}
