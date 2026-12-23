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

	"github.com/prufyx/prufyx/cli/internal/chartstep/chartarchive"
	"github.com/prufyx/prufyx/cli/internal/chartstep/valuechecks"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/rendercompare"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

const compareUsage = "Usage: prufyx " + compareCommand + " --old FILE|DIR --new FILE|DIR --to kubernetes=X.Y.Z\n" +
	"  rendered files:  --old-again FILE|DIR --rendered-for X.Y [--renders-include-crds]\n" +
	"  plain files:     --plain-files\n" +
	"  chart packages:  --old-chart TGZ --new-chart TGZ [--helm-values FILE ...] [--helm-values-complete]\n" +
	"  declarations:    [--cluster-matches-old] [--from kubernetes=X.Y.Z] [--distribution NAME]\n" +
	"                   [--from COMPONENT=X.Y.Z] [--to COMPONENT=X.Y.Z] (" + compareComponents + ")\n" +
	"  report:          [--format human|json|markdown] [--redact] [--fail-on blocked|unknown|none]"

const compareHelp = compareUsage + "\n\n" +
	"The answer is BLOCKED or UNKNOWN. A finding covers only what its check read.\n" +
	"Exit status: 10 BLOCKED, 11 otherwise, 2 input not accepted, 3 knowledge integrity failure.\n" +
	"Guide: " + docsURL + "/render-compare.md"

// compareComponents are the names --from and --to take besides kubernetes.
const compareComponents = "cortex, prometheus, thanos"

// maxValuesFiles bounds the values files of one comparison.
const maxValuesFiles = 8

var (
	kubernetesMinor = regexp.MustCompile(`^1\.(0|[1-9][0-9]?)$`)
	// kubernetesVersion is a full Kubernetes version; its group is the minor.
	kubernetesVersion = regexp.MustCompile(`^(1\.(?:0|[1-9][0-9]?))\.(?:0|[1-9][0-9]{0,2})$`)
	componentVersion  = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})$`)
)

type repeated []string

func (r *repeated) String() string         { return strings.Join(*r, ",") }
func (r *repeated) Set(value string) error { *r = append(*r, value); return nil }

// compareDuplicates is duplicateFlags for all flags but the ones that are
// given once per name or file.
func compareDuplicates(args []string) bool {
	var rest []string
	for _, arg := range args {
		switch strings.SplitN(strings.TrimLeft(arg, "-"), "=", 2)[0] {
		case "from", "to", "helm-values":
			if strings.HasPrefix(arg, "-") {
				continue
			}
		}
		rest = append(rest, arg)
	}
	return duplicateFlags(rest)
}

// componentVersions reads repeated NAME=VERSION values, each name once.
func componentVersions(values []string) (kubernetesVersionGiven string, components map[string]string, ok bool) {
	components = map[string]string{}
	seen := map[string]bool{}
	for _, value := range values {
		name, version, found := strings.Cut(value, "=")
		if !found || seen[name] {
			return "", nil, false
		}
		seen[name] = true
		switch {
		case name == "kubernetes" && kubernetesVersion.MatchString(version):
			kubernetesVersionGiven = version
		case slices.Contains(scanrun.ReaderComponents(), name) && componentVersion.MatchString(version):
			components[name] = version
		default:
			return "", nil, false
		}
	}
	return kubernetesVersionGiven, components, true
}

// compare runs the comparison of two renders. It exits ExitBlocked on a
// BLOCKED finding and ExitUnknown otherwise; only --fail-on turns one of the
// two into ExitOK, and says so on standard error.
func (r runtime) compare(args []string) int {
	var in rendercompare.Input
	var oldPath, newPath, againPath, oldChart, newChart, format, failOn string
	var from, to, valuesPaths repeated
	fs := flag.NewFlagSet(compareCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&oldPath, "old", "", "render of the installed version")
	fs.StringVar(&newPath, "new", "", "render of the proposed version")
	fs.StringVar(&againPath, "old-again", "", "second render of the installed version")
	fs.Var(&to, "to", "kubernetes=X.Y.Z or COMPONENT=X.Y.Z")
	fs.Var(&from, "from", "kubernetes=X.Y.Z or COMPONENT=X.Y.Z")
	fs.Var(&valuesPaths, "helm-values", "a values file you set")
	fs.StringVar(&oldChart, "old-chart", "", "package of the installed chart")
	fs.StringVar(&newChart, "new-chart", "", "package of the proposed chart")
	fs.BoolVar(&in.ValuesComplete, "helm-values-complete", false, "the values files are all the values you set")
	fs.BoolVar(&in.PlainFiles, "plain-files", false, "no tool rendered these files")
	fs.StringVar(&in.RenderedFor, "rendered-for", "", "Kubernetes minor the renders were made for")
	fs.StringVar(&format, "format", rendercompare.FormatHuman, "human, json or markdown")
	fs.StringVar(&failOn, "fail-on", scanrun.FailOnUnknown, "blocked, unknown or none")
	fs.BoolVar(&in.Redact, "redact", false, "replace names and paths with digests")
	fs.BoolVar(&in.ClusterMatchesOld, "cluster-matches-old", false, "the cluster holds what the old render shows")
	fs.BoolVar(&in.CRDsIncluded, "renders-include-crds", false, "the renders hold the crds/ folder")
	fs.StringVar(&in.Distribution, "distribution", "", "distribution of the cluster")
	if compareDuplicates(args) || fs.Parse(args) != nil || fs.NArg() != 0 || oldPath == "" || newPath == "" {
		return r.usage(compareUsage)
	}
	target, toComponents, toRead := componentVersions(to)
	current, fromComponents, fromRead := componentVersions(from)
	renderedForGiven := false
	fs.Visit(func(f *flag.Flag) { renderedForGiven = renderedForGiven || f.Name == "rendered-for" })
	if !toRead || !fromRead || target == "" ||
		(renderedForGiven && !kubernetesMinor.MatchString(in.RenderedFor)) ||
		!slices.Contains([]string{rendercompare.FormatHuman, rendercompare.FormatMarkdown, rendercompare.FormatJSON}, format) ||
		!slices.Contains([]string{scanrun.FailOnBlocked, scanrun.FailOnUnknown, scanrun.FailOnNone}, failOn) ||
		(in.Distribution != "" && !scanconfig.ValidDistribution(in.Distribution)) {
		return r.usage(compareUsage)
	}
	in.To, in.Target = target, kubernetesVersion.FindStringSubmatch(target)[1]
	in.From, in.FromComponents, in.ToComponents = current, fromComponents, toComponents
	if current != "" && minorOf(kubernetesVersion.FindStringSubmatch(current)[1]) > minorOf(in.Target) {
		return r.usage(compareUsage)
	}
	switch {
	case in.PlainFiles && (againPath != "" || renderedForGiven || in.CRDsIncluded || oldChart != "" || newChart != ""):
		return r.usage("--plain-files declares that no tool rendered the files: it takes no --old-again, --rendered-for, --renders-include-crds or chart package")
	case (oldChart == "") != (newChart == ""):
		return r.usage("--old-chart and --new-chart are given together")
	case oldChart == "" && (len(valuesPaths) > 0 || in.ValuesComplete):
		return r.usage("--helm-values and --helm-values-complete are read with --old-chart and --new-chart")
	case in.ValuesComplete && len(valuesPaths) == 0:
		return r.usage("--helm-values-complete needs the values files (--helm-values)")
	case len(valuesPaths) > maxValuesFiles:
		return r.usage(fmt.Sprintf("at most %d values files", maxValuesFiles))
	case againPath != "" && sameFile(oldPath, againPath):
		return r.usage("--old-again is the same file or folder as --old: render the installed version a second time; for files no tool rendered, use --plain-files")
	}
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
	if oldChart != "" {
		in.Charts = &rendercompare.Charts{}
		for _, chart := range []struct {
			flag, path string
			into       *rendercompare.ChartPackage
		}{{"--old-chart", oldChart, &in.Charts.Old}, {"--new-chart", newChart, &in.Charts.New}} {
			record, raw, err := intake.ReadFile(chart.path, compareFileOptions(chartarchive.MaxArchiveBytes))
			if err != nil {
				return r.usage(compareInputMessage(chart.flag, err, in.Redact))
			}
			files, err := chartarchive.Read(raw)
			unread := ""
			switch {
			case errors.Is(err, chartarchive.ErrTooDeep):
				unread = "the " + strings.TrimSuffix(strings.TrimPrefix(chart.flag, "--"), "-chart") + " chart package is not read: " + err.Error() + " (nested)"
			case err != nil:
				return r.usage(chart.flag + ": " + err.Error())
			}
			*chart.into = rendercompare.ChartPackage{SHA256: record.Digest, Files: files, Unread: unread}
		}
	}
	for _, path := range valuesPaths {
		record, raw, err := intake.ReadFile(path, compareFileOptions(valuechecks.MaxFileBytes))
		if err != nil {
			return r.usage(compareInputMessage("--helm-values", err, in.Redact))
		}
		if chartarchive.TooDeep(raw) {
			return r.usage("--helm-values is not accepted: " + chartarchive.ErrTooDeep.Error() + " (nested)")
		}
		in.Values = append(in.Values, rendercompare.ValuesFile{Name: path, SHA256: record.Digest, Raw: raw})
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

// compareFileOptions are the input rules of scan for one file.
func compareFileOptions(limit int64) intake.Options {
	return intake.Options{Permissions: intake.RefuseWritable, Limits: intake.Limits{FileBytes: limit, TotalBytes: limit}}
}

// compareInputMessage words a side that cannot be read. Under --redact no path
// and nothing of the file is printed.
func compareInputMessage(name string, err error, redact bool) string {
	const writable = "; run chmod go-w on that file"
	if !redact {
		message := name + ": " + err.Error()
		if errors.Is(err, intake.ErrPermissions) {
			message += writable
		}
		return message
	}
	cause := "it cannot be read"
	switch {
	case errors.Is(err, intake.ErrLimit):
		cause = "a size or count limit is exceeded"
	case errors.Is(err, intake.ErrPermissions):
		cause = "a file is writable by group or other" + writable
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
