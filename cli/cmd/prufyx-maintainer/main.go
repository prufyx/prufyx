// SPDX-License-Identifier: AGPL-3.0-only

// Command prufyx-maintainer provides local, bounded Community maintenance tools.
// It is separate from the end-user compatibility CLI and grants no publication authority.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/extract/changelogcli"
	"github.com/prufyx/prufyx/cli/internal/maintainer/chartversions"
	"github.com/prufyx/prufyx/cli/internal/maintainer/contribution"
	"github.com/prufyx/prufyx/cli/internal/maintainer/corpusattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
	"github.com/prufyx/prufyx/cli/internal/maintainer/docstables"
	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
	"github.com/prufyx/prufyx/cli/internal/maintainer/factorymirror"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgeexport"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgepack"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgepacket"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgetargets"
	"github.com/prufyx/prufyx/cli/internal/maintainer/localkind"
	"github.com/prufyx/prufyx/cli/internal/maintainer/onboardbundle"
	"github.com/prufyx/prufyx/cli/internal/maintainer/projectonboarding"
	"github.com/prufyx/prufyx/cli/internal/maintainer/releasefreshness"
	"github.com/prufyx/prufyx/cli/internal/maintainer/releasegate"
	"github.com/prufyx/prufyx/cli/internal/maintainer/releasehelpers"
	"github.com/prufyx/prufyx/cli/internal/maintainer/releaseworkflow"
	"github.com/prufyx/prufyx/cli/internal/maintainer/reviewrecord"
	"github.com/prufyx/prufyx/cli/internal/maintainer/rulecheck"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecapture"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecorpus"
	"github.com/prufyx/prufyx/cli/internal/maintainer/stagingreceipt"
	"github.com/prufyx/prufyx/cli/internal/maintainer/supportinventory"
	"github.com/prufyx/prufyx/cli/internal/maintainer/targetdraft"
	"github.com/prufyx/prufyx/cli/internal/maintainer/targetguard"
)

type commandError struct {
	code    int
	message string
	err     error
	printed bool
}

func (e *commandError) Error() string { return e.message }
func (e *commandError) Unwrap() error { return e.err }

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		var command *commandError
		if errors.As(err, &command) {
			if !command.printed {
				fmt.Fprintln(os.Stderr, err)
			}
			os.Exit(command.code)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if handled, code := knowledgegate.SupervisedApprovalMain(args, os.Stdin, stdout, stderr); handled {
		if code != 0 {
			return &commandError{code: code, message: "approval failed", printed: true}
		}
		return nil
	}
	if len(args) == 0 {
		return usageError()
	}
	var repeatable []string
	if len(args) > 1 && args[0] == "knowledge-publish" && args[1] == "finalize-root-transition" {
		repeatable = []string{"--signatures"}
	}
	if len(args) > 1 && args[0] == "knowledge-publish" && args[1] == "finalize-rotated-package" {
		repeatable = []string{"--successor-root"}
	}
	if len(args) > 1 && args[0] == "project" && args[1] == "init" {
		repeatable = []string{"--exact-tag"}
	}
	if len(args) > 1 && args[0] == "evidence" && args[1] == "repin" {
		repeatable = []string{"--project", "--rules"}
	}
	if args[0] == "factory" {
		repeatable = factorymirror.RepeatableFlags(args)
	}
	if duplicateLongFlag(args[1:], repeatable) {
		return &commandError{code: 2, message: "prufyx-maintainer: duplicate option rejected"}
	}
	switch args[0] {
	case "package-knowledge":
		return runPackageKnowledge(args[1:], stderr)
	case "export-knowledge":
		return runExportKnowledge(args[1:], stdout)
	case "knowledge-publish":
		return runKnowledgePublish(args[1:], stdout)
	case "knowledge-targets":
		if code := knowledgetargets.Run(args[1:], stdout, stderr); code != 0 {
			return &commandError{code: code, message: "knowledge-targets failed", printed: true}
		}
		return nil
	case "knowledge-sign":
		return runKnowledgeSign(args[1:], stdout, stderr)
	case "support-inventory":
		return runSupportInventory(args[1:], stderr)
	case "docs-tables":
		return runDocsTables(args[1:])
	case "k8s-declared":
		return runK8sDeclared(args[1:])
	case "qa-report":
		return runQAReport(args[1:])
	case "release-notes":
		return runReleaseNotes(args[1:], stdout)
	case "range-propose":
		return runRangePropose(args[1:], stdout)
	case "subprojects":
		return runSubprojects(args[1:], stdout)
	case "release-docs":
		return runReleaseDocs(args[1:], stdout)
	case "release-gate":
		return runReleaseGate(args[1:])
	case "staging-receipt":
		if err := stagingreceipt.Run(args[1:], os.Stdin, stdout, stderr); err != nil {
			return &commandError{code: 2, message: "staging receipt: operation rejected", err: err}
		}
		return nil
	case "release-metadata", "release-verify-version", "release-verify-demo", "release-verify-scoped", "release-archive-smoke-receipt", "release-sbom", "release-verify-archive", "release-verify-marker":
		if err := releasehelpers.Run(args, os.Stdin, stdout, stderr); err != nil {
			return &commandError{code: 2, message: "release helper: operation rejected", err: err}
		}
		return nil
	case "release-freshness":
		if err := releasefreshness.Run(args[1:], stdout, stderr); err != nil {
			return &commandError{code: 1, message: "release-freshness: " + err.Error()}
		}
		return nil
	case "knowledge-packet":
		if err := knowledgepacket.Run(args[1:], stdout, stderr); err != nil {
			return &commandError{code: 1, message: "knowledge-packet: " + err.Error()}
		}
		return nil
	case "release-sign":
		return runReleaseSign(args[1:], stdout, stderr)
	case "release":
		if err := releaseworkflow.Run(args[1:], stdout, stderr); err != nil {
			return &commandError{code: 2, message: "release workflow: operation rejected", err: err}
		}
		return nil
	case "local-kind":
		return runLocalKind(args[1:], stdout, stderr)
	case "contribution":
		return runContribution(args[1:], stdout, stderr)
	case "contribution-candidates":
		return runContributionCandidates(args[1:], stdout, stderr)
	case "selected-source-import":
		return runSelectedSourceImport(args[1:], stderr)
	case "source-corpus":
		if code := sourcecorpus.Run(args[1:], stdout, stderr); code != 0 {
			return &commandError{code: code, message: "source-corpus failed", printed: true}
		}
		return nil
	case "corpus-attestation":
		if code := runCorpusAttestation(args[1:], stdout, stderr); code != 0 {
			return &commandError{code: code, message: "corpus-attestation failed", printed: true}
		}
		return nil
	case "review-record":
		if len(args) > 1 && args[1] == "new" {
			return runReviewRecordNew(args[2:], stdout, stderr)
		}
		if len(args) == 2 && (args[1] == "help" || args[1] == "-h" || args[1] == "--help") {
			_, err := fmt.Fprintln(stdout, "usage: prufyx-maintainer review-record <new|verify> [options]")
			return err
		}
		if err := reviewrecord.Run(args[1:], stdout); err != nil {
			return &commandError{code: 2, message: "review-record: record rejected", err: err}
		}
		return nil
	case "public-source-capture":
		if code := sourcecapture.Run(context.Background(), args[1:], stdout, stderr, sourcecapture.FixedHTTPSFetcher{}, time.Now); code != 0 {
			return &commandError{code: code, message: "public-source-capture failed", printed: true}
		}
		return nil
	case "project":
		if code := projectonboarding.Run(context.Background(), args[1:], stdout, stderr, projectonboarding.Options{}); code != 0 {
			return &commandError{code: code, message: "project onboarding failed", printed: true}
		}
		return nil
	case "evidence":
		if len(args) > 1 && args[1] == "reattest" {
			return runEvidenceReattest(args[2:], stdout, stderr)
		}
		if code := runEvidenceRepin(args[1:], stdout, stderr); code != 0 {
			return &commandError{code: code, message: "evidence repin failed", printed: true}
		}
		return nil
	case "factory":
		return runFactory(args[1:], stdout, stderr)
	case "extract":
		return runExtract(args[1:], stdout, stderr)
	case "changelog":
		if code := changelogcli.Main(args[1:], stdout, stderr); code != 0 {
			return &commandError{code: code, message: "changelog failed", printed: true}
		}
		return nil
	case "consensus":
		return runConsensus(args[1:], stdout, stderr)
	case "served-lists":
		return runServedLists(args[1:], stdout, stderr)
	case "chart-api-surface":
		return runChartAPISurface(args[1:], stdout, stderr)
	case "chart-versions":
		if code := chartversions.Main(args[1:], time.Now, stdout, stderr); code != 0 {
			return &commandError{code: code, message: "chart-versions failed", printed: true}
		}
		return nil
	case "gate":
		return runGate(args[1:], stdout, stderr)
	case "approval":
		return runApproval(args[1:], stdout, stderr)
	case "coverage":
		return runCoverage(args[1:], stdout, stderr)
	case "rule":
		if code := runRuleCheck(args[1:], stdout, stderr); code != 0 {
			return &commandError{code: code, message: "rule validate failed", printed: true}
		}
		return nil
	case "onboard-bundle":
		if code := onboardbundle.Run(args[1:], stdout, stderr); code != 0 {
			return &commandError{code: code, message: "onboard-bundle failed", printed: true}
		}
		return nil
	case "target-draft":
		if code := targetdraft.Run(args[1:], stdout, stderr); code != 0 {
			return &commandError{code: code, message: "target-draft failed", printed: true}
		}
		return nil
	case "target-check":
		root, err := cliRoot()
		if err != nil {
			return &commandError{code: 2, message: "target-check: CLI root is unavailable", err: err}
		}
		if code := targetguard.Run(args[1:], root, stdout, stderr); code != 0 {
			return &commandError{code: code, message: "target-check failed", printed: true}
		}
		return nil
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, "usage: prufyx-maintainer <project|contribution|contribution-candidates|selected-source-import|source-corpus|corpus-attestation|review-record|public-source-capture|evidence|factory|extract|changelog|consensus|served-lists|chart-versions|chart-api-surface|gate|approval|rule|onboard-bundle|target-check|target-draft|coverage|export-knowledge|knowledge-targets|package-knowledge|knowledge-publish|knowledge-packet|knowledge-sign|support-inventory|docs-tables|k8s-declared|range-propose|qa-report|release-notes|release-docs|release-gate|staging-receipt|release|local-kind|release-*> [options]")
		return nil
	default:
		return usageError()
	}
}

// runLocalKind is intentionally an explicit, manual proof command. It creates
// a disposable kind cluster and never reads the user's ordinary kubeconfig.
func runLocalKind(args []string, stdout, stderr io.Writer) error {
	root, err := cliRoot()
	if err != nil {
		return &commandError{code: 2, message: "local-kind: CLI root is unavailable", err: err}
	}
	flags := flag.NewFlagSet("local-kind", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	opts := localkind.Options{FixtureDir: filepath.Join(root, "examples", "community", "local-kind")}
	flags.StringVar(&opts.Prufyx, "prufyx", "", "absolute prufyx executable")
	flags.StringVar(&opts.Collector, "collector", "", "absolute prufyx-collector executable")
	flags.StringVar(&opts.Evidence, "evidence", "", "new absolute evidence directory")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || opts.Prufyx == "" || opts.Collector == "" || opts.Evidence == "" {
		return &commandError{code: 2, message: "local-kind: command rejected"}
	}
	if err := localkind.Run(opts, stdout, stderr); err != nil {
		return &commandError{code: 2, message: "local-kind: proof failed", err: err}
	}
	return nil
}

func duplicateLongFlag(args []string, repeatable []string) bool {
	allowed := map[string]bool{}
	for _, name := range repeatable {
		allowed[name] = true
	}
	seen := map[string]bool{}
	// awaitingValue is true right after an option written without "=": the
	// next token may be that option's value.
	awaitingValue := false
	for _, arg := range args {
		if arg == "--" {
			// Go's flag package takes "--" right after a value-taking option
			// as that option's value and keeps parsing, so the scan goes on
			// too. Anywhere else "--" ends the options. (After a boolean
			// option this reads on into positional arguments, which can only
			// add a refusal.)
			if awaitingValue {
				awaitingValue = false
				continue
			}
			break
		}
		// Go's flag package accepts -name as well as --name: both spell
		// the same option. A lone "-" and negative numbers are values.
		if !strings.HasPrefix(arg, "--") {
			if len(arg) < 2 || arg[0] != '-' || (arg[1] >= '0' && arg[1] <= '9') {
				awaitingValue = false
				continue
			}
			arg = "-" + arg
		}
		name, _, hasValue := strings.Cut(arg, "=")
		awaitingValue = !hasValue
		if seen[name] && !allowed[name] {
			return true
		}
		seen[name] = true
	}
	return false
}

func runReleaseGate(args []string) error {
	if len(args) == 0 {
		return &commandError{code: 2, message: "release gate: command rejected"}
	}
	mode := args[0]
	flags := flag.NewFlagSet("release-gate "+mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	opts := releasegate.Options{}
	flags.StringVar(&opts.SourceRoot, "source-root", "", "Community source checkout")
	flags.StringVar(&opts.PolicyPath, "policy", "", "Community shipping policy")
	flags.StringVar(&opts.Go, "go", "go", "exact Go executable")
	switch mode {
	case "generate":
		flags.StringVar(&opts.OutputPath, "output", "", "new manifest output")
	case "verify":
		flags.StringVar(&opts.ManifestPath, "manifest", "", "source manifest")
	case "stage":
		flags.StringVar(&opts.ManifestPath, "manifest", "", "source manifest")
		flags.StringVar(&opts.OutputPath, "output", "", "new source stage")
		flags.BoolVar(&opts.RunNativeChecks, "run-native-checks", false, "run native staged-tree checks")
	default:
		return &commandError{code: 2, message: "release gate: command rejected"}
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || opts.SourceRoot == "" || opts.PolicyPath == "" || opts.Go == "" {
		return &commandError{code: 2, message: "release gate: command rejected"}
	}
	var err error
	switch mode {
	case "generate":
		if opts.OutputPath == "" {
			return &commandError{code: 2, message: "release gate: command rejected"}
		}
		_, err = releasegate.Generate(opts)
	case "verify":
		if opts.ManifestPath == "" {
			return &commandError{code: 2, message: "release gate: command rejected"}
		}
		_, err = releasegate.Verify(opts)
	case "stage":
		if opts.ManifestPath == "" || opts.OutputPath == "" {
			return &commandError{code: 2, message: "release gate: command rejected"}
		}
		_, err = releasegate.Stage(opts)
	}
	if err != nil {
		return &commandError{code: 2, message: "release gate: operation rejected", err: err}
	}
	return nil
}

func runContribution(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return &commandError{code: 2, message: "contribution-packet: command rejected"}
	}
	root, rootErr := cliRoot()
	if rootErr != nil {
		return &commandError{code: 2, message: "contribution-packet: CLI root is unavailable", err: rootErr}
	}
	mode := args[0]
	flags := flag.NewFlagSet("contribution "+mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	opts := contribution.RunOptions{Mode: mode}
	switch mode {
	case "validate", "verify-sources":
		flags.StringVar(&opts.Validate.PacketPath, "packet", "", "candidate packet")
		flags.StringVar(&opts.Validate.LandscapePath, "landscape", filepath.Join(root, "internal/cncfcheck/data/landscape-projects.json"), "pinned CNCF landscape")
		if mode == "verify-sources" {
			flags.StringVar(&opts.SourceRoot, "source-root", "", "local content-addressed source root")
		}
	case "scaffold":
		flags.StringVar(&opts.Scaffold.Kind, "kind", "", "submission kind")
		flags.StringVar(&opts.Scaffold.ProjectSlug, "project-slug", "", "project slug")
		flags.StringVar(&opts.Scaffold.DisplayName, "display-name", "", "project display name")
		flags.StringVar(&opts.Scaffold.Repository, "repository", "", "canonical GitHub repository")
		flags.StringVar(&opts.Scaffold.CurrentVersion, "current-version", "", "current version")
		flags.StringVar(&opts.Scaffold.ProposedVersion, "proposed-version", "", "proposed version")
		flags.StringVar(&opts.Scaffold.TargetVersion, "target-version", "", "target version")
		flags.StringVar(&opts.Scaffold.Operation, "operation", "", "planned operation")
		flags.StringVar(&opts.Scaffold.Output, "output", "", "new private packet path")
	default:
		return &commandError{code: 2, message: "contribution-packet: command rejected"}
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return &commandError{code: 2, message: "contribution-packet: command rejected", err: err}
	}
	raw, err := contribution.Run(opts)
	if err != nil {
		return &commandError{code: 2, message: "contribution-packet: packet rejected", err: err}
	}
	if len(raw) > 0 {
		if _, err := stdout.Write(raw); err != nil {
			return fmt.Errorf("write contribution output: %w", err)
		}
	}
	return nil
}

func runContributionCandidates(args []string, stdout, stderr io.Writer) error {
	root, rootErr := cliRoot()
	if rootErr != nil {
		return &commandError{code: 2, message: "contribution-candidates: CLI root is unavailable", err: rootErr}
	}
	flags := flag.NewFlagSet("contribution-candidates", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var directory, landscape string
	flags.StringVar(&directory, "directory", filepath.Join(root, "examples/contributions"), "candidate directory")
	flags.StringVar(&landscape, "landscape", filepath.Join(root, "internal/cncfcheck/data/landscape-projects.json"), "pinned CNCF landscape")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || directory == "" || landscape == "" {
		return &commandError{code: 2, message: "contribution-candidates: rejected", err: err}
	}
	raw, err := contribution.ValidateCandidates(directory, landscape)
	if err != nil {
		return &commandError{code: 2, message: "contribution-candidates: rejected", err: err}
	}
	if _, err := stdout.Write(raw); err != nil {
		return fmt.Errorf("write candidate output: %w", err)
	}
	return nil
}

func runSelectedSourceImport(args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("selected-source-import", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	opts := contribution.ImportOptions{}
	flags.StringVar(&opts.CorpusRoot, "corpus-root", "", "reviewed corpus root")
	flags.StringVar(&opts.CollectionIndex, "collection-index", "", "accepted collection index")
	flags.StringVar(&opts.ExpectedIndexDigest, "expected-index-digest", "", "expected index digest")
	flags.StringVar(&opts.Output, "output", "", "selected source manifest output")
	flags.BoolVar(&opts.Check, "check", false, "verify output is current")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || opts.CorpusRoot == "" || opts.CollectionIndex == "" || opts.ExpectedIndexDigest == "" || opts.Output == "" {
		return &commandError{code: 2, message: "selected-source import: rejected", err: err}
	}
	if err := contribution.ImportSelectedSourceRecords(opts); err != nil {
		return &commandError{code: 2, message: "selected-source import: rejected", err: err}
	}
	return nil
}

func usageError() error {
	return &commandError{code: 2, message: "prufyx-maintainer: unknown or missing command"}
}

func runPackageKnowledge(args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("package-knowledge", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	profile := flags.String("profile", "", "fixed target profile")
	input := flags.String("input", "", "operator-prepared metadata/ and targets/ directory")
	output := flags.String("output", "", "new archive in a private 0700 parent")
	if err := flags.Parse(args); err != nil {
		return &commandError{code: 2, message: "package-knowledge: packaging rejected", err: err}
	}
	if flags.NArg() != 0 || *profile == "" || *input == "" || *output == "" {
		return &commandError{code: 2, message: "package-knowledge: packaging rejected"}
	}
	if err := knowledgepack.WritePackage(*input, *output, *profile); err != nil {
		return &commandError{code: 2, message: "package-knowledge: packaging rejected", err: err}
	}
	return nil
}

func runExportKnowledge(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("export-knowledge", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	profile := flags.String("profile", "cncf-projects", "cncf-projects (default); single-target export is retired")
	revision := flags.String("revision", "", "positive external semantic revision")
	output := flags.String("output", "", "new per-project targets directory")
	previous := flags.String("previous-index", "", "cncf-projects: previously published index; unchanged projects keep their revision")
	oldest := flags.String("oldest-client", "", exportOldestClientHelp)
	report := flags.Bool("report", false, "print one JSON line naming what was left out of the targets")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *profile == "" || *revision == "" || *output == "" {
		return &commandError{code: 2, message: "export-knowledge: command rejected"}
	}
	var excluded cncfcheck.PublishExclusions
	if err := knowledgeexport.Write(knowledgeexport.Options{Profile: *profile, Revision: *revision, Output: *output, PreviousIndex: *previous, OldestClient: *oldest, Exclusions: &excluded}); err != nil {
		return &commandError{code: 2, message: "export-knowledge: command rejected" + clientReason(err), err: err}
	}
	if !*report {
		return nil
	}
	return printJSON(stdout, struct {
		ListedAttestationsExcluded int      `json:"listedAttestationsExcluded"`
		CommunityProjectsLeftOut   []string `json:"communityProjectsLeftOut,omitempty"`
	}{excluded.ListedAttestations, excluded.CommunityProjects})
}

// exportOldestClientHelp is the help of --oldest-client of export-knowledge.
const exportOldestClientHelp = "version of the oldest supported client; required, and a client below " + cncfcheck.PublicationClientFloor + " is refused (the package names it as its minClientVersion)"

// clientReason is the text that follows a refusal of an export that names a
// client below the publication floor. Only that one fixed client error is
// printed; any other cause (paths, files) stays out of the message.
func clientReason(err error) string {
	if errors.Is(err, cncfcheck.ErrPublicationClientTooOld) {
		return ": " + cncfcheck.ErrPublicationClientTooOld.Error()
	}
	return ""
}

func cliRoot() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("get working directory: %w", err)
	}
	current := cwd
	for depth := 0; depth < 12; depth++ {
		for _, candidate := range []string{current, filepath.Join(current, "cli")} {
			if info, err := os.Stat(filepath.Join(candidate, "go.mod")); err == nil && info.Mode().IsRegular() {
				return candidate, nil
			}
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	return "", fmt.Errorf("locate cli root from %s", cwd)
}

// runEvidenceRepin wires the evidence-repin maintainer subcommand. It reads
// an optional GitHub token from the environment (GITHUB_TOKEN, falling
// back to GH_TOKEN) to raise the unauthenticated GitHub API rate limit; the
// token is never required, never logged, and never written to disk by this
// command itself.
func runEvidenceRepin(args []string, stdout, stderr io.Writer) int {
	root, err := cliRoot()
	if err != nil {
		fmt.Fprintln(stderr, "evidence: CLI root is unavailable")
		return 2
	}
	defaultRulePacks := []string{
		filepath.Join(root, "internal/cncfcheck/data/rules.json"),
		filepath.Join(root, "internal/projectcheck/data/rules.json"),
	}
	defaultPinnedLines := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(coveragereport.PinnedLinesPath, "cli/")))
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	apiFetcher := evidencerepin.GitHubAPIFetcher{Token: token, OnRefusal: evidencerepin.NewHTTPRefusalReporter(stderr)}
	return evidencerepin.RunWith(context.Background(), args, stdout, stderr, evidencerepin.Deps{
		API:                apiFetcher,
		Blobs:              sourcecapture.FixedHTTPSFetcher{},
		Now:                time.Now,
		DefaultRulePacks:   defaultRulePacks,
		DefaultPinnedLines: defaultPinnedLines,
		ParsePinnedLines:   parsePinnedLinesFile,
		OpenMirror:         factorymirror.OpenRepinSource,
		Refs:               evidencerepin.GitHubRefFetcher{},
	})
}

func parsePinnedLinesFile(raw []byte) (evidencerepin.PinnedLines, error) {
	file, err := coveragereport.ParseLines(raw)
	if err != nil {
		return nil, err
	}
	out := make(evidencerepin.PinnedLines, len(file.Projects))
	for slug, proj := range file.Projects {
		out[slug] = append([]string(nil), proj.Lines...)
	}
	return out, nil
}

// runCorpusAttestation wires the corpus-attestation maintainer subcommand. It
// computes over the whole embedded rule pack, never a filtered view, and
// writes or verifies the attestation asset the runtime scope path consumes.
func runCorpusAttestation(args []string, stdout, stderr io.Writer) int {
	// --tree names the tree it works on, so no CLI root is needed from the
	// working directory: an unavailable root is left empty and Run refuses
	// only when a default path would need it.
	root, err := cliRoot()
	if err != nil {
		root = ""
	}
	return corpusattest.Run(args, stdout, stderr, root)
}

func runSupportInventory(args []string, stderr io.Writer) error {
	root, err := cliRoot()
	if err != nil {
		return &commandError{code: 2, message: "support inventory: CLI root is unavailable", err: err}
	}
	flags := flag.NewFlagSet("support-inventory", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cfg := supportinventory.Config{}
	flags.StringVar(&cfg.Rules, "rules", filepath.Join(root, "internal/cncfcheck/data/rules.json"), "CNCF rule pack")
	flags.StringVar(&cfg.Landscape, "landscape", filepath.Join(root, "internal/cncfcheck/data/landscape-projects.json"), "CNCF landscape inventory")
	flags.StringVar(&cfg.CertContract, "cert-contract", filepath.Join(root, "internal/certmanagervalues/source-contract-v1.json"), "cert-manager source contract")
	flags.StringVar(&cfg.PrometheusContract, "prometheus-contract", filepath.Join(root, "internal/prometheusmode/source-contract-v1.json"), "Prometheus source contract")
	flags.StringVar(&cfg.SPIFFEProfile, "spiffe-profile", filepath.Join(root, "internal/spiffex509svid/data/profile.json"), "SPIFFE profile")
	flags.StringVar(&cfg.CloudEventsProfile, "cloudevents-profile", filepath.Join(root, "internal/cloudeventsstructuredjson/data/profile.json"), "CloudEvents profile")
	flags.StringVar(&cfg.TiKVProfile, "tikv-profile", filepath.Join(root, "internal/tikvgcpv2/data/profile.json"), "TiKV profile")
	flags.StringVar(&cfg.CNCFPrepareSource, "cncf-prepare-source", filepath.Join(root, "internal/communityapp/cncf_prepare.go"), "CNCF preparer dispatch source")
	flags.StringVar(&cfg.ProjectRules, "community-project-rules", filepath.Join(root, "internal/projectcheck/data/rules.json"), "community-project rule pack")
	flags.StringVar(&cfg.ProjectRegistry, "community-project-registry", filepath.Join(root, "internal/projectcheck/data/projects.json"), "community-project identity registry")
	selected := flags.String("selected-source-manifest", "", "reviewed selected-source manifest")
	jsonOutput := flags.String("json-output", "", "generated canonical JSON output")
	markdownOutput := flags.String("markdown-output", "", "generated Markdown output")
	check := flags.Bool("check", false, "verify outputs are current")
	if err := flags.Parse(args); err != nil {
		return &commandError{code: 2, message: "support inventory: generation rejected", err: err}
	}
	if flags.NArg() != 0 || *selected == "" || *jsonOutput == "" || *markdownOutput == "" {
		return &commandError{code: 2, message: "support inventory: generation rejected"}
	}
	cfg.SelectedSourceManifest = *selected
	jsonRaw, markdown, err := supportinventory.Generate(cfg)
	if err != nil {
		return &commandError{code: 2, message: "support inventory: generation rejected", err: err}
	}
	if *check {
		currentJSON, currentMarkdown, readErr := readOutputPair(*jsonOutput, *markdownOutput)
		if readErr != nil || string(currentJSON) != string(jsonRaw) || string(currentMarkdown) != markdown {
			return &commandError{code: 2, message: "support inventory: generated output is stale"}
		}
		return nil
	}
	if err := writeOutputPair(*jsonOutput, jsonRaw, *markdownOutput, []byte(markdown)); err != nil {
		return &commandError{code: 2, message: "support inventory: cannot commit generated outputs", err: err}
	}
	return nil
}

// runDocsTables writes, or with --check verifies, the documentation tables
// generated from the reviewed data compiled into Prufyx (the custom-resource
// table and the crd.version-removal targets), under docs/generated of the CLI
// root.
func runDocsTables(args []string) error {
	flags := flag.NewFlagSet("docs-tables", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	rootFlag := flags.String("root", "", "CLI root (default: the module directory above the working directory)")
	check := flags.Bool("check", false, "verify the generated tables are current")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return &commandError{code: 2, message: "docs tables: usage: prufyx-maintainer docs-tables [--root DIR] [--check]", err: err}
	}
	root := *rootFlag
	if root == "" {
		var err error
		if root, err = cliRoot(); err != nil {
			return &commandError{code: 2, message: "docs tables: CLI root is unavailable", err: err}
		}
	}
	files := docstables.Generate()
	if len(files) != 2 {
		return &commandError{code: 2, message: "docs tables: expected two generated files"}
	}
	first, second := filepath.Join(root, files[0].Path), filepath.Join(root, files[1].Path)
	if *check {
		a, b, err := readOutputPair(first, second)
		if err != nil {
			return &commandError{code: 2, message: "docs tables: cannot read the generated outputs: " + err.Error(), err: err}
		}
		for i, current := range [][]byte{a, b} {
			if string(current) != files[i].Content {
				return &commandError{code: 2, message: "docs tables: " + files[i].Path + " is stale (run prufyx-maintainer docs-tables)"}
			}
		}
		return nil
	}
	if err := writeOutputPair(first, []byte(files[0].Content), second, []byte(files[1].Content)); err != nil {
		return &commandError{code: 2, message: "docs tables: cannot write generated outputs", err: err}
	}
	return nil
}

// runRuleCheck wires the "rule validate" subcommand: an offline-by-default
// validator for a community-contributed rule candidate. It never writes to a
// rules.json file and never publishes a claim; it only reports findings.
func runRuleCheck(args []string, stdout, stderr io.Writer) int {
	root, err := cliRoot()
	if err != nil {
		fmt.Fprintln(stderr, "rule: CLI root is unavailable")
		return 2
	}
	defaults := rulecheck.CLIOptions{
		ExistingRulesPaths: []string{
			filepath.Join(root, "internal/cncfcheck/data/rules.json"),
			filepath.Join(root, "internal/projectcheck/data/rules.json"),
		},
	}
	return rulecheck.Run(args, stdout, stderr, defaults)
}
