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

	"github.com/prufyx/prufyx/cli/internal/chartstep/fixedfields"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/rendercompare"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

const compareUsage = "Usage: prufyx " + compareCommand + " --old OLD.yaml --new NEW.yaml [--old-again OLD2.yaml] --target 1.N --rendered-for 1.N" +
	" [--format text|markdown|json] [--cluster-holds-old-render] [--renders-include-crds] [--current-kubernetes 1.N] [--distribution NAME]"

var kubernetesMinor = regexp.MustCompile(`^1\.(0|[1-9][0-9]?)$`)

// compare runs the comparison of two renders. It exits ExitBlocked on a
// BLOCKED finding and ExitUnknown otherwise; no path of it exits ExitOK.
func (r runtime) compare(args []string) int {
	var in rendercompare.Input
	var oldPath, newPath, againPath, format string
	fs := flag.NewFlagSet(compareCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&oldPath, "old", "", "render of the installed version")
	fs.StringVar(&newPath, "new", "", "render of the proposed version")
	fs.StringVar(&againPath, "old-again", "", "second render of the installed version")
	fs.StringVar(&in.Target, "target", "", "Kubernetes minor of the cluster")
	fs.StringVar(&in.RenderedFor, "rendered-for", "", "Kubernetes minor the renders were made for")
	fs.StringVar(&format, "format", rendercompare.FormatText, "text, markdown or json")
	fs.BoolVar(&in.ClusterHoldsOldRender, "cluster-holds-old-render", false, "the cluster holds what the old render shows")
	fs.BoolVar(&in.CRDsIncluded, "renders-include-crds", false, "the renders hold the crds/ folder")
	fs.StringVar(&in.CurrentKubernetes, "current-kubernetes", "", "Kubernetes minor the cluster runs now")
	fs.StringVar(&in.Distribution, "distribution", "", "distribution of the cluster")
	if duplicateFlags(args) || fs.Parse(args) != nil || fs.NArg() != 0 ||
		oldPath == "" || newPath == "" || !kubernetesMinor.MatchString(in.Target) || !kubernetesMinor.MatchString(in.RenderedFor) ||
		!slices.Contains([]string{rendercompare.FormatText, rendercompare.FormatMarkdown, rendercompare.FormatJSON}, format) ||
		(in.Distribution != "" && !scanconfig.ValidDistribution(in.Distribution)) ||
		(in.CurrentKubernetes != "" && (!kubernetesMinor.MatchString(in.CurrentKubernetes) || minorOf(in.CurrentKubernetes) > minorOf(in.Target))) {
		return r.usage(compareUsage)
	}
	if againPath != "" && sameFile(oldPath, againPath) {
		return r.usage("--old-again must be a second render of the installed version, not the file given as --old")
	}
	for _, input := range []struct {
		path string
		into *[]byte
	}{{oldPath, &in.Old}, {againPath, &in.OldAgain}, {newPath, &in.New}} {
		if input.path == "" {
			continue
		}
		_, raw, err := intake.ReadFile(input.path, intake.Options{Permissions: intake.RefuseWritable, Limits: intake.Limits{FileBytes: fixedfields.MaxRenderBytes}})
		if err != nil {
			return r.usage(err.Error())
		}
		*input.into = raw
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
	if result.Report.Blocked() {
		return ExitBlocked
	}
	return ExitUnknown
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
