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

const compareUsage = "Usage: prufyx " + compareCommand + " --old FILE|DIR --new FILE|DIR --to kubernetes=X.Y.Z\n" +
	"  rendered files:  --old-again FILE|DIR [--new-again FILE|DIR] --rendered-for X.Y [--renders-include-crds]\n" +
	"  plain files:     --plain-files\n" +
	"  declarations:    [--cluster-matches-old] [--from kubernetes=X.Y.Z] [--distribution NAME]\n" +
	"  no version:      --kubernetes-not-stated instead of --to kubernetes=X.Y.Z (checks that need it are not done)\n" +
	"                   [--from COMPONENT=X.Y.Z] [--to COMPONENT=X.Y.Z] (" + compareComponents + ")\n" +
	"  own registry:    [--project-image COMPONENT=REPOSITORY] (repeatable; no tag or digest)\n" +
	"  report:          [--format human|json|markdown] [--redact] [--fail-on blocked|unknown|none]\n" +
	"  program records: [--option-records DIR]"

const compareHelp = compareUsage + "\n" +
	"  This form runs no program. --fail-on defaults to unknown.\n\n" +
	CompareFoldersUsage + "\n" +
	"  This form RUNS helm and kustomize (or kubectl kustomize) from your PATH;\n" +
	"  helm downloads the chart. --fail-on means what it means for scan and defaults to unknown.\n" +
	"  blocked turns the UNKNOWN of a comparison into exit 0; none turns BLOCKED\n" +
	"  into 0 as well. An API version the target does not serve is never lowered.\n" +
	"  What was there to compare and was not: only none gives exit 0.\n" +
	"  A change with no upgrade step in it exits 0; its report says so.\n" +
	"  With --to, such a change that uses an API version not served exits 10 or 11.\n" +
	"  A lowered exit is noted on standard error; the verdict stays.\n\n" +
	"The flags of the two forms cannot be mixed.\n" +
	"The answer is BLOCKED or UNKNOWN. A finding covers only what its check read.\n" +
	"Exit status: 10 BLOCKED, 11 otherwise, 2 input not accepted, 3 knowledge integrity failure.\n" +
	"--fail-on blocked turns the UNKNOWN of a comparison into 0; when nothing was compared,\n" +
	"only none does.\n" +
	"Guides: " + docsURL + "/render-compare.md\n" +
	"        " + docsURL + "/compare-repository.md"

// compareComponents are the names --from and --to take besides kubernetes.
const compareComponents = "cortex, prometheus, thanos"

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
		case "from", "to", "project-image":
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
	var oldPath, newPath, againPath, newAgainPath, format, failOn string
	var from, to, images repeated
	fs := flag.NewFlagSet(compareCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&oldPath, "old", "", "render of the installed version")
	fs.StringVar(&newPath, "new", "", "render of the proposed version")
	fs.StringVar(&againPath, "old-again", "", "second render of the installed version")
	fs.StringVar(&newAgainPath, "new-again", "", "second render of the proposed version")
	fs.Var(&to, "to", "kubernetes=X.Y.Z or COMPONENT=X.Y.Z")
	fs.Var(&from, "from", "kubernetes=X.Y.Z or COMPONENT=X.Y.Z")
	fs.Var(&images, "project-image", "COMPONENT=REPOSITORY")
	fs.BoolVar(&in.PlainFiles, "plain-files", false, "no tool rendered these files")
	fs.StringVar(&in.RenderedFor, "rendered-for", "", "Kubernetes minor the renders were made for")
	fs.StringVar(&format, "format", rendercompare.FormatHuman, "human, json or markdown")
	fs.StringVar(&failOn, "fail-on", scanrun.FailOnUnknown, "blocked, unknown or none")
	fs.BoolVar(&in.Redact, "redact", false, "replace names and paths with digests")
	fs.BoolVar(&in.ClusterMatchesOld, "cluster-matches-old", false, "the cluster holds what the old render shows")
	fs.BoolVar(&in.CRDsIncluded, "renders-include-crds", false, "the renders hold the crds/ folder")
	fs.StringVar(&in.Distribution, "distribution", "", "distribution of the cluster")
	fs.Func("option-records", "directory of program option records", optionRecords(&in))
	var notStated bool
	fs.BoolVar(&notStated, "kubernetes-not-stated", false, "no Kubernetes version is stated")
	if compareDuplicates(args) || fs.Parse(args) != nil || fs.NArg() != 0 || oldPath == "" || newPath == "" {
		return r.usage(compareUsage)
	}
	target, toComponents, toRead := componentVersions(to)
	current, fromComponents, fromRead := componentVersions(from)
	renderedForGiven := false
	fs.Visit(func(f *flag.Flag) { renderedForGiven = renderedForGiven || f.Name == "rendered-for" })
	// Without a version, nothing may be declared that only means something with one.
	if notStated && (target != "" || current != "" || renderedForGiven || in.Distribution != "") {
		return r.usage(compareUsage)
	}
	if !toRead || !fromRead || (target == "" && !notStated) ||
		(renderedForGiven && !kubernetesMinor.MatchString(in.RenderedFor)) ||
		!slices.Contains([]string{rendercompare.FormatHuman, rendercompare.FormatMarkdown, rendercompare.FormatJSON}, format) ||
		!slices.Contains([]string{scanrun.FailOnBlocked, scanrun.FailOnUnknown, scanrun.FailOnNone}, failOn) ||
		(in.Distribution != "" && !scanconfig.ValidDistribution(in.Distribution)) {
		return r.usage(compareUsage)
	}
	if target != "" {
		in.To, in.Target = target, kubernetesVersion.FindStringSubmatch(target)[1]
	}
	in.From, in.FromComponents, in.ToComponents = current, fromComponents, toComponents
	for _, value := range images {
		if err := scanrun.AddProjectImage(&in.ProjectImages, value); err != nil {
			// The message of scan quotes what was written before "=", which may
			// be a repository.
			if in.Redact {
				return r.usage("--project-image is not accepted (the value is not shown under --redact): give COMPONENT=REPOSITORY, without tag or digest, with COMPONENT one of " +
					compareComponents + ", and each repository for one component")
			}
			return r.usage(strings.ReplaceAll(err.Error(), "prufyx scan --help", "prufyx "+compareCommand+" --help"))
		}
	}
	if err := scanrun.CheckProjectImageOwners(in.ProjectImages); err != nil {
		return r.usage(err.Error())
	}
	if current != "" && minorOf(kubernetesVersion.FindStringSubmatch(current)[1]) > minorOf(in.Target) {
		return r.usage(compareUsage)
	}
	switch {
	case in.PlainFiles && (againPath != "" || newAgainPath != "" || renderedForGiven || in.CRDsIncluded):
		return r.usage("--plain-files declares that no tool rendered the files: it takes no --old-again, --new-again, --rendered-for or --renders-include-crds")
	case newAgainPath != "" && sameFile(newPath, newAgainPath):
		return r.usage("--new-again is the same file or folder as --new: render the proposed version a second time")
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
		{"--new-again", newAgainPath, func(s rendercompare.Side) { in.NewAgain = &s }},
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
		message := err.Error()
		if in.PlainFiles {
			message = plainRefusal.Replace(message)
		}
		return r.usage(message)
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
	if result.Report.FixedFields != "" {
		fmt.Fprintln(r.stderr, "prufyx: "+result.Report.FixedFields)
	}
	verdict := ExitUnknown
	if result.Report.Blocked() {
		verdict = ExitBlocked
	}
	// The policy of --fail-on is the one of scan, but blocked lowers the UNKNOWN
	// of a comparison only: where nothing was compared, no check ran.
	lowered := failOn == scanrun.FailOnNone || (failOn == scanrun.FailOnBlocked && verdict == ExitUnknown && !result.NothingCompared)
	if result.NotServed || !lowered {
		if result.NothingCompared && verdict == ExitUnknown {
			fmt.Fprintf(r.stderr, "prufyx: nothing was compared (see the note and Checks in the report): exit %d, because no check ran\n", verdict)
		}
		return verdict
	}
	fmt.Fprintf(r.stderr, "prufyx: note: verdict %s (exit %d) reported as exit %d by --fail-on %s; this is not a PASS\n", result.Report.Verdict, verdict, ExitOK, failOn)
	return ExitOK
}

// plainRefusal words a refusal of files no tool made.
var plainRefusal = strings.NewReplacer("a render's", "a side's", "a render ", "a side ", "old render", "old files", "new render", "new files", " render, which", " side, which", "one release at a time", "fewer objects at a time")

// compareInputMessage words a side that cannot be read. Under --redact no path
// and nothing of the file is printed.
func compareInputMessage(name string, err error, redact bool) string {
	const writable = "; run chmod go-w on that file"
	const oneRelease = "a side is over the bound of 16 MiB, or of the files or documents read; compare one release at a time"
	var twice *intake.RepeatedKey
	if !redact {
		if errors.Is(err, intake.ErrLimit) {
			return name + ": " + oneRelease
		}
		// The key is not printed: a flow entry written without a space is a key,
		// and holds a value.
		if errors.As(err, &twice) {
			return name + ": " + strconv.QuoteToASCII(twice.File) + ": " + twice.What() + ": write it once"
		}
		message := name + ": " + err.Error()
		if errors.Is(err, intake.ErrPermissions) {
			message += writable
		}
		return message
	}
	cause := "it cannot be read"
	switch {
	case errors.As(err, &twice):
		cause = twice.What()
	case errors.Is(err, intake.ErrLimit):
		cause = oneRelease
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
