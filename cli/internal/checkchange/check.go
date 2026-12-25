// SPDX-License-Identifier: AGPL-3.0-only

// Package checkchange answers one change of a repository, given as the folder
// before it and the folder after it, with one report. It knows nothing of the
// service that holds the repository.
//
// It writes the difference of the two folders for the planner of updaterender,
// runs the user's own helm or kustomize as that plan says, over files of the
// before folder only, and hands the two sides to the compare command. The
// answer is BLOCKED or UNKNOWN. The report holds no path of this machine and no
// time.
package checkchange

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/prufyx/prufyx/cli/internal/communityapp"
	"github.com/prufyx/prufyx/cli/internal/rendercompare"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
	"github.com/prufyx/prufyx/cli/internal/updaterender"
)

// Schema names the JSON report.
const Schema = "prufyx.io/compare-repository/v1alpha1"

// Formats of the report.
const (
	FormatText     = "text"
	FormatMarkdown = "markdown"
	FormatJSON     = "json"
)

const (
	maxRenderBytes = 8 << 20
	maxSaidBytes   = 32 << 10
	helmLimit      = 120 * time.Second
)

// Options are one check. To and From are lines of COMPONENT=VERSION; Config is
// a file relative to the before folder.
type Options struct {
	Before, After                  string
	To, From, Distribution, Config string
	RepositoryURL, Branch          string
	Format, Version                string
	// FailOn is the --fail-on policy of scan: unknown, blocked or none.
	FailOn                    string
	ClusterMatchesOld, Redact bool
}

// Lines on standard error that say why an exit code is what it is.
const (
	NothingCompared = "prufyx: nothing was compared"
	NotServed       = "prufyx: the new side uses an API version the target does not serve"
)

// notComparedText is what the report says when nothing was compared.
const notComparedText = "Nothing was compared. This is not a pass: no check ran."

// NoUpgradeStep is what a check says of a change with no upgrade step, and
// uncheckedText what it says of the deployment files that changed.
const (
	NoUpgradeStep = "no upgrade step in this change; nothing was compared"
	uncheckedText = "These files changed without a version change and were not checked: "
	maxUnchecked  = 20
)

// Report is the answer. Reason is set when nothing was compared.
type Report struct {
	Schema       string                `json:"schema"`
	Verdict      string                `json:"verdict"`
	Compared     bool                  `json:"compared"`
	Reason       string                `json:"reason,omitempty"`
	NextStep     string                `json:"nextStep,omitempty"`
	Step         []string              `json:"step,omitempty"`
	RenderedWith string                `json:"renderedWith,omitempty"`
	Comparison   *rendercompare.Report `json:"comparison,omitempty"`
	// NoStep: the change holds no upgrade step; Unchecked are the deployment
	// files it changes.
	NoStep    bool     `json:"noUpgradeStep,omitempty"`
	Unchecked []string `json:"unchecked,omitempty"`
	// NotCompared are the changed files the planned step does not cover and of
	// which it cannot be said that they hold no upgrade step.
	NotCompared []string `json:"notCompared,omitempty"`
	// NotRead are the changed files that are no YAML and no documentation,
	// NotReadCount their number.
	NotRead      []string `json:"notRead,omitempty"`
	NotReadCount int      `json:"notReadCount,omitempty"`
	// SourcesNotRead are the other sources of the application of the step,
	// which were not rendered.
	SourcesNotRead []string `json:"sourcesNotRead,omitempty"`
	// HelmSaid is the part of helm's error that can be shown, see
	// updaterender.HelmError.
	HelmSaid []string `json:"helmSaid,omitempty"`
	// notServed: the new side uses an API version the target does not serve.
	notServed bool
}

// ErrUsage is an input that is not accepted. Its text is fixed.
var ErrUsage = errors.New("input not accepted")

func usage(message string) error { return fmt.Errorf("%w: %s", ErrUsage, message) }

func (o Options) check() error {
	switch {
	case o.Before == "" || o.After == "":
		return usage("--before and --after are both needed")
	case o.Format != FormatText && o.Format != FormatMarkdown && o.Format != FormatJSON:
		return usage("--format is text, markdown or json")
	case o.FailOn != scanrun.FailOnUnknown && o.FailOn != scanrun.FailOnBlocked && o.FailOn != scanrun.FailOnNone:
		return usage("--fail-on is blocked, unknown or none")
	}
	if _, ok := updaterender.ParseRepositoryURL(o.RepositoryURL); !ok && o.RepositoryURL != "" {
		return usage("--repository-url is the https or http address of the repository, without a user")
	}
	return nil
}

// Run writes the report to stdout and returns the exit code of the verdict: 10
// BLOCKED, 11 otherwise, also when nothing was compared; 2 input not accepted,
// 3 knowledge integrity failure. It is 0 only when FailOn lowers a verdict, as
// for scan, and then says so on stderr. Unlike scan, blocked does not lower a
// check in which something changed and was not compared: only none does. A
// source of an application that is not read is named; what the change touched of
// what it can read is in NotCompared.
// A change with no upgrade step returns 0 and its report says so.
func Run(ctx context.Context, o Options, stdout, stderr io.Writer) int {
	report, err := answer(ctx, o, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "prufyx: %s\n", err)
		if errors.Is(err, ErrUsage) {
			return communityapp.ExitUsage
		}
		return communityapp.ExitIntegrity
	}
	out, err := render(report, o.Format)
	if err == nil {
		_, err = stdout.Write(out)
	}
	if err != nil {
		fmt.Fprintln(stderr, "prufyx: the report cannot be written")
		return communityapp.ExitIntegrity
	}
	if report.NoStep {
		fmt.Fprintln(stderr, "prufyx: "+NoUpgradeStep)
		return communityapp.ExitOK
	}
	verdict := communityapp.ExitUnknown
	if report.Verdict == rendercompare.VerdictBlocked {
		verdict = communityapp.ExitBlocked
	}
	// The policy of --fail-on is the one of scan, but blocked lowers the UNKNOWN
	// of a comparison only: where nothing was compared, no check ran.
	lowered := o.FailOn == scanrun.FailOnNone || (o.FailOn == scanrun.FailOnBlocked && verdict == communityapp.ExitUnknown && report.Compared && len(report.NotCompared) == 0)
	if len(report.SourcesNotRead) > 0 {
		fmt.Fprintf(stderr, "prufyx: a source of the application was not read: %s; no check ran on it\n", strings.Join(report.SourcesNotRead, ", "))
	}
	if report.notServed || !lowered {
		if !report.Compared {
			fmt.Fprintf(stderr, "prufyx: nothing was compared: %s; next: %s; exit %d, because no check ran\n", report.Reason, report.NextStep, verdict)
		} else if len(report.NotCompared) > 0 {
			fmt.Fprintf(stderr, "prufyx: changed files were not compared: %s; exit %d, because no check ran on them\n", strings.Join(report.NotCompared, ", "), verdict)
		}
		return verdict
	}
	fmt.Fprintf(stderr, "prufyx: note: verdict %s (exit %d) reported as exit %d by --fail-on %s; this is not a PASS\n", report.Verdict, verdict, communityapp.ExitOK, o.FailOn)
	return communityapp.ExitOK
}

// none is a check in which nothing was compared.
func none(stderr io.Writer, reason, next string) (Report, error) {
	fmt.Fprintln(stderr, NothingCompared)
	return Report{Schema: Schema, Verdict: rendercompare.VerdictUnknown, Reason: reason, NextStep: next}, nil
}

var errWork = errors.New("the work files cannot be written")

var sideNames = [2]string{"before", "after"}

// noStep is a check of a change with no upgrade step. It is not a pass.
func noStep(unchecked []string, redact bool) Report {
	return Report{Schema: Schema, Verdict: rendercompare.VerdictUnknown, Reason: NoUpgradeStep, NoStep: true, Unchecked: listed(unchecked, redact)}
}

func skipped(report Report, line string) Report {
	if line != "" {
		report.Step = append(report.Step, line)
	}
	return report
}

func answer(ctx context.Context, o Options, stderr io.Writer) (Report, error) {
	fail := refused(stderr)
	if err := o.check(); err != nil {
		return fail(err)
	}
	var sides [2]folder
	for i, dir := range []string{o.Before, o.After} {
		side, err := openFolder(dir)
		if err != nil {
			var refused *refusal
			if !errors.As(err, &refused) {
				return fail(usage("found nothing to compare in the " + sideNames[i] + " folder: --" + sideNames[i] + " is not a folder that can be read"))
			}
			return fail(err)
		}
		defer side.root.Close()
		sides[i] = side
	}
	// One folder for both sides compares a checkout with itself.
	before, errBefore := os.Stat(o.Before)
	after, errAfter := os.Stat(o.After)
	if errBefore != nil || errAfter != nil || os.SameFile(before, after) {
		return none(stderr, "before and after are the same folder; check the checkout step", "give the folder before the change and the folder after it")
	}
	for i, side := range sides {
		holds, err := side.holdsDeployment()
		if err != nil {
			return fail(err)
		}
		if !holds {
			return none(stderr, "found nothing to compare in the "+sideNames[i]+" folder", "give a folder that holds the deployment files of the repository")
		}
	}
	changed, err := withoutStep(ctx, o, sides)
	if err != nil {
		return fail(err)
	}
	read := func(report Report) Report {
		report.NotReadCount = len(changed.notRead)
		if report.NotReadCount > 0 {
			report.NotRead = listed(changed.notRead, o.Redact)
		}
		return report
	}
	if len(changed.doubts) == 0 {
		report, err := unstepped(ctx, o, sides, changed.unchecked, stderr)
		return read(report), err
	}
	// A source file no tool reads is no version line for the planner either.
	aside := map[string]bool{}
	for _, name := range changed.notRead {
		aside[name] = !slices.Contains(changed.doubts, name)
	}
	var plan updaterender.Plan
	report, err := stepOf(ctx, o, sides, aside, changed.doubts[0], &plan, stderr)
	if err != nil {
		return Report{}, err
	}
	report, err = beside(ctx, o, sides, plan, changed.unchecked, changed.doubts, report, stderr)
	return read(report), err
}

// notReadLine says how many changed files were not read, or "".
func notReadLine(r Report) string {
	what := " files not read"
	switch r.NotReadCount {
	case 0:
		return ""
	case 1:
		what = " file not read"
	}
	names := strings.Join(r.NotRead, ", ")
	// Under --redact the list says only how many there are.
	if strings.HasSuffix(names, "names withheld") {
		return strconv.Itoa(r.NotReadCount) + what + ", names withheld\n"
	}
	return strconv.Itoa(r.NotReadCount) + what + ": " + names + "\n"
}

// sourcesNotRead is what a report names of the sources that were not rendered:
// all of them or, under redact, only their number.
func sourcesNotRead(sources []string, redact bool) []string {
	switch n := len(sources); {
	case redact && n == 1:
		return []string{"1 source, names withheld"}
	case redact && n > 1:
		return []string{strconv.Itoa(n) + " sources, names withheld"}
	}
	return sources
}

// refused turns a refusal into a check in which nothing was compared.
func refused(stderr io.Writer) func(error) (Report, error) {
	return func(err error) (Report, error) {
		var one *refusal
		if errors.As(err, &one) {
			report, err := none(stderr, one.reason, one.next)
			var helm withSaid
			if errors.As(err, &helm) {
				report.HelmSaid = helm.said
			}
			return report, err
		}
		return Report{}, err
	}
}

// stepOf plans, renders and compares the one step of the change. made is set to
// the plan when there is one.
func stepOf(ctx context.Context, o Options, sides [2]folder, aside map[string]bool, doubt string, made *updaterender.Plan, stderr io.Writer) (result Report, _ error) {
	fail := refused(stderr)
	diff, err := unified(sides[0], sides[1], aside)
	if err != nil {
		return fail(err)
	}

	work, err := os.MkdirTemp("", "prufyx-check-")
	if err != nil {
		return fail(errWork)
	}
	defer os.RemoveAll(work)
	dirs := map[string]string{}
	for _, name := range []string{"tree", "plan", "home", "cwd"} {
		dirs[name] = filepath.Join(work, name)
		if err := os.Mkdir(dirs[name], 0o700); err != nil {
			return fail(errWork)
		}
	}
	if err := sides[0].copyTo(dirs["tree"]); err != nil {
		return fail(errRead)
	}
	plan, err := updaterender.Make(diff, updaterender.Options{
		Root: dirs["tree"], Out: dirs["plan"], Config: o.Config, To: o.To, From: o.From, Distribution: o.Distribution,
		RepositoryURL: o.RepositoryURL, BaseBranch: o.Branch, ClusterMatchesOld: o.ClusterMatchesOld, Redact: o.Redact,
		Kustomize: true, TargetOptional: true,
	})
	var unplanned *updaterender.Unknown
	if errors.As(err, &unplanned) {
		reason, next := unplanned.Reason, updaterender.NextStep(unplanned.Reason)
		// The planner saw no version line, but one changed file cannot be told.
		if reason == updaterender.ReasonNoVersion {
			file := "a changed file"
			if !o.Redact {
				file = doubt
			}
			reason, next = "cannot tell whether "+file+" holds an upgrade step", "check the change of that file by hand"
		}
		report, err := none(stderr, reason, next)
		return skipped(skipped(report, unplanned.Detail), unplanned.Skipped), err
	}
	if err != nil {
		return fail(errWork)
	}
	*made = plan
	// The step that was not checked is named, and what the plan left out is said
	// also when nothing is compared.
	defer func() {
		if result.Schema != "" {
			result.SourcesNotRead = sourcesNotRead(plan.Unread, o.Redact)
		}
		if !result.Compared && result.Schema != "" {
			result = skipped(skipped(result, "not checked, "+plan.Note[0]), plan.Skipped)
		}
	}()

	old, next := filepath.Join(work, "old.yaml"), filepath.Join(work, "new.yaml")
	sidesArgs := []string{"--old", old, "--new", next}
	renderedWith := ""
	oldRaw, newRaw := plan.PlainOld, plan.PlainNew
	if newRaw == nil {
		render := func(ctx context.Context, plan updaterender.Plan, dirs map[string]string) (string, [4][]byte, error) {
			return renders(ctx, plan, dirs, o.Redact)
		}
		if plan.Build[0] != "" {
			render = builds
		}
		var post *kustomizer
		if len(plan.Post.Kustomizations) > 0 {
			found, err := findKustomize(ctx, dirs)
			if err != nil {
				return fail(err)
			}
			post = &found
		}
		tool, outputs, err := render(ctx, plan, dirs)
		if err != nil {
			return fail(err)
		}
		if post != nil {
			if outputs, err = post.apply(plan.Post.Kustomizations, dirs, outputs); err != nil {
				return fail(err)
			}
			tool += " and " + post.version()
		}
		renderedWith = tool
		oldRaw, newRaw = outputs[0], outputs[2]
		againFile := filepath.Join(work, "old-again.yaml")
		if err := os.WriteFile(againFile, outputs[1], 0o600); err != nil {
			return fail(errWork)
		}
		newAgainFile := filepath.Join(work, "new-again.yaml")
		if err := os.WriteFile(newAgainFile, outputs[3], 0o600); err != nil {
			return fail(errWork)
		}
		sidesArgs = append(sidesArgs, "--old-again", againFile, "--new-again", newAgainFile)
	}
	if plan.Expect != "" && !bytes.Contains(newRaw, []byte(plan.Expect)) {
		return none(stderr, "the new render does not use the new tag", "find the value the chart takes this image from, and compare your own renders with prufyx compare")
	}
	if bytes.Equal(oldRaw, newRaw) {
		return none(stderr, "the two renders are the same bytes, so there is nothing to compare", "check that the changed version is the one your values select")
	}
	if os.WriteFile(old, oldRaw, 0o600) != nil || os.WriteFile(next, newRaw, 0o600) != nil {
		return fail(errWork)
	}

	args := append(append([]string{"compare"}, sidesArgs...), plan.Compare...)
	// compare lowers its exit to 0 under --fail-on none, except for an API
	// version the target does not serve: that is all the exit code is read for.
	args = append(args, "--format", "json", "--fail-on", scanrun.FailOnNone)
	var out, notes bytes.Buffer
	code := communityapp.RunCLI(ctx, args, &out, &notes, o.Version)
	if code == communityapp.ExitIntegrity {
		return fail(errors.New("the comparison failed the knowledge integrity check"))
	}
	var compared rendercompare.Report
	accepted := code == communityapp.ExitOK || code == communityapp.ExitBlocked || code == communityapp.ExitUnknown
	if !accepted || json.Unmarshal(out.Bytes(), &compared) != nil || compared.Schema != rendercompare.Schema ||
		compared.Verdict != rendercompare.VerdictBlocked && compared.Verdict != rendercompare.VerdictUnknown {
		return none(stderr, "compare did not accept the renders (a side is at most 16 MiB and 256 documents)", "render one release at a time and give the renders to prufyx compare")
	}
	for _, note := range strings.SplitAfter(notes.String(), "\n") {
		if !strings.Contains(note, "--fail-on") {
			_, _ = io.WriteString(stderr, note)
		}
	}
	// Exit 0 under --fail-on none also lowers a finding a rule blocks.
	notServed := code != communityapp.ExitOK || len(unserved(compared)) > 0
	if notServed {
		fmt.Fprintln(stderr, NotServed)
	}
	inOwnWords(&compared)
	// The digests are of files of this run, which nobody has.
	compared.Inputs = []rendercompare.InputFile{}
	report := Report{Schema: Schema, Verdict: compared.Verdict, Compared: true, Step: plan.Note, RenderedWith: renderedWith, Comparison: &compared,
		notServed: notServed}
	if compared.Verdict == rendercompare.VerdictUnknown {
		report.NextStep = comparedNext(o, plan, compared)
		compared.Headline += " Next step: " + report.NextStep + "."
	}
	return report, nil
}

// comparedNext is the one thing to do first about an UNKNOWN comparison.
func comparedNext(o Options, plan updaterender.Plan, compared rendercompare.Report) string {
	for _, check := range compared.Checks {
		if len(check.Findings) > 0 {
			return "read each finding and do what it says, or check it by hand"
		}
	}
	switch {
	case compared.Target == "":
		return "give the version the cluster will run with to (flag --to kubernetes=X.Y.Z) and run again"
	case !o.ClusterMatchesOld:
		return "if the cluster runs what the before folder renders, declare cluster-matches-old (flag --cluster-matches-old) and run again"
	case plan.NoCurrent && plan.NoDistribution:
		return "declare what the cluster runs now with from and distribution (flags --from and --distribution) and run again"
	case plan.NoCurrent:
		return "declare what the cluster runs now with from (flag --from kubernetes=X.Y.Z) and run again"
	case plan.NoDistribution:
		return "declare the distribution the cluster runs (flag --distribution) and run again"
	}
	return "check by hand what the lines Not done and Not checked name"
}

// bounded keeps the first limit bytes and remembers that more came. The buffer
// is no embedded field: its ReadFrom would let a copy pass the limit by.
type bounded struct {
	kept  bytes.Buffer
	limit int
	over  bool
}

func (b *bounded) Write(p []byte) (int, error) {
	n := len(p)
	if room := b.limit - b.kept.Len(); n > room {
		b.over, p = true, p[:room]
	}
	b.kept.Write(p)
	return n, nil
}

// renders runs the user's helm: each side twice. It
// gets the arguments of the plan, an empty kubeconfig and an empty environment
// but PATH. Its messages can quote values: of the one that made a render fail,
// only what updaterender.HelmError lets through is kept, and nothing under
// redact.
func renders(ctx context.Context, plan updaterender.Plan, dirs map[string]string, redact bool) (string, [4][]byte, error) {
	var out [4][]byte
	// The chart of an image step is a folder of the repository, which helm reads
	// by itself: nothing in it may be a link.
	for _, argument := range plan.Old {
		if !filepath.IsAbs(argument) || !strings.HasPrefix(argument, dirs["tree"]) {
			continue
		}
		err := filepath.WalkDir(argument, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && d.Type()&os.ModeSymlink != 0 {
				return fs.ErrInvalid
			}
			return err
		})
		if err != nil {
			return "", out, &refusal{"a symbolic link or an oversized file is in the chart of the repository", "put a regular file of at most 8 MiB in its place, or give your own two renders to prufyx compare"}
		}
	}
	helm, err := exec.LookPath("helm")
	if err != nil || !filepath.IsAbs(helm) {
		return "", out, &refusal{"helm is not installed", "install helm, then run again"}
	}
	kubeconfig := filepath.Join(dirs["home"], "kubeconfig")
	if err := os.WriteFile(kubeconfig, nil, 0o600); err != nil {
		return "", out, errWork
	}
	home := dirs["home"]
	said := &bounded{limit: maxSaidBytes}
	run := runner(ctx, helm, "helm", dirs["cwd"], said, []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home, "KUBECONFIG=" + kubeconfig,
		"HELM_CACHE_HOME=" + home + "/cache", "HELM_CONFIG_HOME=" + home + "/config", "HELM_DATA_HOME=" + home + "/data",
		"HELM_PLUGINS=" + home + "/plugins", "HELM_REPOSITORY_CACHE=" + home + "/cache/repository",
		"HELM_REPOSITORY_CONFIG=" + home + "/config/repositories.yaml", "HELM_REGISTRY_CONFIG=" + home + "/config/registry.json",
	})
	var shown []string
	out, err = twice(run, [4][]string{plan.Old, plan.Old, plan.New, plan.New}, func(side string) *refusal {
		args := plan.Old
		if side == "new" {
			args = plan.New
		}
		// A message that was cut may end in part of a value.
		if !said.over {
			// The work folder is a path of this machine.
			message := bytes.ReplaceAll(said.kept.Bytes(), []byte(filepath.Dir(home)), []byte("[work]"))
			shown = updaterender.HelmError(message, args, redact)
		}
		return &refusal{"helm could not render the chart of the " + side + " side (a private or unreachable repository, a missing dependency or a values error)",
			"run helm template yourself on that version to see its message"}
	})
	if err != nil {
		return "", out, withSaid{err, shown}
	}
	return "helm " + versionOf(run, "version", "--short"), out, nil
}

// withSaid is a failed render with what of helm's error can be shown.
type withSaid struct {
	error
	said []string
}

func (w withSaid) Unwrap() error { return w.error }

// kustomizer is the user's kustomize, or else kubectl kustomize. It gets no
// flag, so plugins, exec functions and charts stay off, and a PATH with no
// program, so it can clone nothing.
type kustomizer struct {
	tool, name string
	prefix     []string
	run        program
}

func findKustomize(ctx context.Context, dirs map[string]string) (kustomizer, error) {
	tool, name, prefix := "kustomize", "kustomize", []string{"build"}
	program, err := exec.LookPath("kustomize")
	if err != nil {
		tool, name, prefix = "kubectl", "kubectl kustomize", []string{"kustomize"}
		program, err = exec.LookPath("kubectl")
	}
	if err != nil || !filepath.IsAbs(program) {
		return kustomizer{}, &refusal{"kustomize is not installed", "install kustomize or kubectl, then run again"}
	}
	home := dirs["home"]
	kubeconfig, empty := filepath.Join(home, "kubeconfig"), filepath.Join(home, "no-programs")
	if os.WriteFile(kubeconfig, nil, 0o600) != nil || os.Mkdir(empty, 0o700) != nil {
		return kustomizer{}, errWork
	}
	const nowhere = "http://127.0.0.1:1"
	run := runner(ctx, program, tool, dirs["cwd"], nil, []string{
		"PATH=" + empty, "HOME=" + home, "TMPDIR=" + home, "XDG_CONFIG_HOME=" + home + "/config", "XDG_CACHE_HOME=" + home + "/cache",
		"KUBECONFIG=" + kubeconfig, "KUBERC=off", "KUSTOMIZE_PLUGIN_HOME=" + home + "/plugins",
		"HTTP_PROXY=" + nowhere, "HTTPS_PROXY=" + nowhere, "NO_PROXY=",
	})
	return kustomizer{tool, name, prefix, run}, nil
}

// version is how the report names the program.
func (k kustomizer) version() string {
	if k.tool != "kustomize" {
		return k.name
	}
	return k.name + " " + versionOf(k.run, "version")
}

// builds runs kustomize over the two folders of the plan, each one twice. The
// folders name no address.
func builds(ctx context.Context, plan updaterender.Plan, dirs map[string]string) (string, [4][]byte, error) {
	var out [4][]byte
	k, err := findKustomize(ctx, dirs)
	if err != nil {
		return "", out, err
	}
	var args [4][]string
	for i, side := range []int{0, 0, 1, 1} {
		args[i] = append(slices.Clone(k.prefix), plan.Build[side])
	}
	out, err = twice(k.run, args, func(side string) *refusal {
		return &refusal{k.name + " could not build the folder of the " + side + " side", "run " + k.name + " yourself to see its message"}
	})
	if err != nil {
		return "", out, err
	}
	return k.version(), out, nil
}

// apply runs the post renderers over each of the four renders, in their order.
// Each step has a folder of its own that holds what the step before it made and
// one kustomization, so nothing else can be named.
func (k kustomizer) apply(steps [][]byte, dirs map[string]string, renders [4][]byte) ([4][]byte, error) {
	for side := range renders {
		which := "old"
		if side > 1 {
			which = "new"
		}
		for _, kustomization := range steps {
			dir, err := os.MkdirTemp(dirs["plan"], "post-*")
			if err != nil || os.WriteFile(filepath.Join(dir, "kustomization.yaml"), kustomization, 0o600) != nil ||
				os.WriteFile(filepath.Join(dir, updaterender.PostResource), renders[side], 0o600) != nil {
				return renders, errWork
			}
			raw, over, err := k.run(maxRenderBytes, append(slices.Clone(k.prefix), dir))
			var refused *refusal
			switch {
			case errors.As(err, &refused):
				return renders, refused
			case over:
				return renders, &refusal{"a render is over 8 MiB", "render one release at a time and give the renders to prufyx compare"}
			case err != nil:
				return renders, &refusal{k.name + " could not apply the postRenderers to the " + which + " render",
					"check that each patch still matches an object of that version, or give your own two renders to prufyx compare"}
			}
			renders[side] = raw
		}
	}
	return renders, nil
}

type program func(limit int, args []string) ([]byte, bool, error)

// runner runs one program with exactly this environment, in an empty folder.
// said, when given, holds the standard error of the last run.
func runner(ctx context.Context, path, name, dir string, said *bounded, environment []string) program {
	return func(limit int, args []string) ([]byte, bool, error) {
		limited, cancel := context.WithTimeout(ctx, helmLimit)
		defer cancel()
		cmd := exec.CommandContext(limited, path, args...)
		cmd.Dir, cmd.WaitDelay, cmd.Env = dir, 10*time.Second, environment
		stdout := &bounded{limit: limit}
		cmd.Stdout = stdout
		if said != nil {
			said.kept.Reset()
			said.over = false
			cmd.Stderr = said
		}
		err := cmd.Run()
		if limited.Err() != nil {
			return nil, false, &refusal{name + " ran over the time limit", "render both versions yourself and give them to prufyx compare"}
		}
		return stdout.kept.Bytes(), stdout.over, err
	}
}

// twice makes each side twice, the old one first. A program's messages can
// quote values: failed is told which side it was and decides what it says.
func twice(run program, args [4][]string, failed func(side string) *refusal) ([4][]byte, error) {
	var out [4][]byte
	for i := range args {
		raw, over, err := run(maxRenderBytes, args[i])
		var refused *refusal
		switch {
		case errors.As(err, &refused):
			return out, refused
		case over:
			return out, &refusal{"a render is over 8 MiB", "render one release at a time and give the renders to prufyx compare"}
		case err != nil:
			return out, failed([]string{"old", "new"}[i/2])
		}
		out[i] = raw
	}
	return out, nil
}

func versionOf(run program, args ...string) string {
	raw, _, err := run(64, args)
	version := strings.Map(func(r rune) rune {
		if r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '+' || r == '-') {
			return r
		}
		return -1
	}, string(raw))
	if err != nil || version == "" {
		return "of unknown version"
	}
	return version
}

// render writes the report. Text and Markdown hold no backquote and no control
// character but the line end.
func render(r Report, format string) ([]byte, error) {
	if format == FormatJSON {
		out, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(out, '\n'), nil
	}
	markdown := format == FormatMarkdown
	var out bytes.Buffer
	title := "Prufyx change check: " + r.Verdict
	if markdown {
		title = "# " + title
	}
	switch {
	case r.NoStep:
		title = NoUpgradeStep
	case r.Comparison == nil:
		title += ": " + r.Reason + ". Next step: " + r.NextStep + "."
	case r.NextStep != "":
		title += ". Next step: " + r.NextStep + "."
	}
	out.WriteString(title + "\n")
	out.WriteString(notReadLine(r))
	for _, source := range r.SourcesNotRead {
		out.WriteString("Not read, another source of the application: " + source + ". The application is not fully compared. Next step: check by hand what that source deploys.\n")
	}
	if r.NoStep {
		if len(r.Unchecked) > 0 {
			out.WriteString(uncheckedText + strings.Join(r.Unchecked, ", ") + "\n")
		}
	} else if r.Comparison == nil {
		out.WriteString("\n" + notComparedText + "\n")
		if len(r.HelmSaid) > 0 {
			// Text of a chart: in Markdown it stays a code block.
			indent := ""
			if markdown {
				indent = "    "
			}
			out.WriteString("\n")
			for _, line := range r.HelmSaid {
				out.WriteString(indent + "helm said: " + line + "\n")
			}
		}
		for _, note := range r.Step {
			if markdown {
				note = "- " + note
			}
			out.WriteString("\n" + note + "\n")
		}
	} else {
		inner := rendercompare.FormatHuman
		if markdown {
			inner = rendercompare.FormatMarkdown
		}
		body, err := rendercompare.Render(*r.Comparison, inner)
		if err != nil {
			return nil, err
		}
		if len(r.NotCompared) > 0 {
			out.WriteString("\nThese changed files were not compared and may change what is deployed: " + strings.Join(r.NotCompared, ", ") + "\n")
		}
		if len(r.Unchecked) > 0 {
			out.WriteString("\n" + uncheckedText + strings.Join(r.Unchecked, ", ") + "\n")
		}
		out.WriteString("\n")
		out.Write(body)
		heading := "What was compared, without rendering:"
		if r.RenderedWith != "" {
			heading = "What was rendered, with " + r.RenderedWith + ":"
		}
		if markdown {
			heading = "## " + heading + "\n"
		}
		out.WriteString("\n" + heading + "\n")
		for _, note := range r.Step {
			if markdown {
				note = "- " + note
			}
			out.WriteString(note + "\n")
		}
	}
	return []byte(strings.Map(func(c rune) rune {
		switch {
		case c == '`':
			return '\''
		case c != '\n' && unicode.IsControl(c):
			return -1
		}
		return c
	}, out.String())), nil
}
