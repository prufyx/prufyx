// SPDX-License-Identifier: AGPL-3.0-only

// Package checkchange answers one change of a repository, given as the folder
// before it and the folder after it, with one report. It knows nothing of the
// service that holds the repository.
//
// It writes the difference of the two folders for the planner of updaterender,
// runs the user's own helm as that plan says, over files of the before folder
// only, and hands the two sides to the compare command. The answer is BLOCKED
// or UNKNOWN. The report holds no path of this machine and no time.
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
	"strings"
	"time"
	"unicode"

	"github.com/prufyx/prufyx/cli/internal/communityapp"
	"github.com/prufyx/prufyx/cli/internal/rendercompare"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
	"github.com/prufyx/prufyx/cli/internal/updaterender"
)

// Schema names the JSON report.
const Schema = "prufyx.io/check-change/v1alpha1"

// Formats of the report.
const (
	FormatText     = "text"
	FormatMarkdown = "markdown"
	FormatJSON     = "json"
)

const (
	maxRenderBytes = 8 << 20
	helmLimit      = 120 * time.Second
)

// Options are one check. To and From are lines of COMPONENT=VERSION; Config is
// a file relative to the before folder.
type Options struct {
	Before, After                  string
	To, From, Distribution, Config string
	RepositoryURL, Branch          string
	Format, FailOn, Version        string
	ClusterMatchesOld, Redact      bool
}

// Report is the answer. Reason is set when nothing was compared.
type Report struct {
	Schema       string                `json:"schema"`
	Verdict      string                `json:"verdict"`
	Reason       string                `json:"reason,omitempty"`
	NextStep     string                `json:"nextStep,omitempty"`
	Step         []string              `json:"step,omitempty"`
	RenderedWith string                `json:"renderedWith,omitempty"`
	Comparison   *rendercompare.Report `json:"comparison,omitempty"`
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
	case o.FailOn != scanrun.FailOnBlocked && o.FailOn != scanrun.FailOnUnknown && o.FailOn != scanrun.FailOnNone:
		return usage("--fail-on is blocked, unknown or none")
	}
	if _, ok := updaterender.ParseRepositoryURL(o.RepositoryURL); !ok && o.RepositoryURL != "" {
		return usage("--repository-url is the https or http address of the repository, without a user")
	}
	return nil
}

// Run writes the report to stdout and returns the exit code of compare: 10
// BLOCKED, 11 otherwise, 0 only where --fail-on lowers one of them, 2 input not
// accepted, 3 knowledge integrity failure.
func Run(ctx context.Context, o Options, stdout, stderr io.Writer) int {
	report, code, err := answer(ctx, o, stderr)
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
	return code
}

// none is a check in which nothing was compared.
func none(o Options, stderr io.Writer, reason, next string) (Report, int, error) {
	report := Report{Schema: Schema, Verdict: rendercompare.VerdictUnknown, Reason: reason, NextStep: next}
	if o.FailOn == scanrun.FailOnUnknown {
		return report, communityapp.ExitUnknown, nil
	}
	fmt.Fprintf(stderr, "prufyx: note: verdict UNKNOWN (exit %d) reported as exit %d by --fail-on %s; this is not a PASS\n", communityapp.ExitUnknown, communityapp.ExitOK, o.FailOn)
	return report, communityapp.ExitOK, nil
}

var errWork = errors.New("the work files cannot be written")

func answer(ctx context.Context, o Options, stderr io.Writer) (Report, int, error) {
	fail := func(err error) (Report, int, error) {
		var refused *refusal
		if errors.As(err, &refused) {
			return none(o, stderr, refused.reason, refused.next)
		}
		return Report{}, 0, err
	}
	if err := o.check(); err != nil {
		return fail(err)
	}
	var sides [2]folder
	for i, dir := range []string{o.Before, o.After} {
		side, err := openFolder(dir)
		if err != nil {
			var refused *refusal
			if !errors.As(err, &refused) {
				return fail(usage([]string{"--before", "--after"}[i] + " is not a folder that can be read"))
			}
			return fail(err)
		}
		defer side.root.Close()
		sides[i] = side
	}
	diff, err := unified(sides[0], sides[1])
	if err != nil {
		return fail(err)
	}
	if len(diff) == 0 {
		return none(o, stderr, "no version update: the two folders hold the same files", "give the folder before the change and the folder after it")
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
	})
	var unplanned *updaterender.Unknown
	if errors.As(err, &unplanned) {
		return none(o, stderr, unplanned.Reason, updaterender.NextStep(unplanned.Reason))
	}
	if err != nil {
		return fail(errWork)
	}

	old, next := filepath.Join(work, "old.yaml"), filepath.Join(work, "new.yaml")
	sidesArgs := []string{"--old", old, "--new", next}
	renderedWith := ""
	oldRaw, newRaw := plan.PlainOld, plan.PlainNew
	if newRaw == nil {
		version, outputs, err := renders(ctx, plan, dirs)
		if err != nil {
			return fail(err)
		}
		renderedWith = "helm " + version
		oldRaw, newRaw = outputs[0], outputs[2]
		againFile := filepath.Join(work, "old-again.yaml")
		if err := os.WriteFile(againFile, outputs[1], 0o600); err != nil {
			return fail(errWork)
		}
		sidesArgs = append(sidesArgs, "--old-again", againFile)
	}
	if plan.Expect != "" && !bytes.Contains(newRaw, []byte(plan.Expect)) {
		return none(o, stderr, "the new render does not use the new tag, so nothing was compared", "find the value the chart takes this image from, and compare your own renders with prufyx compare")
	}
	if bytes.Equal(oldRaw, newRaw) {
		return none(o, stderr, "the two renders are the same bytes, so there is nothing to compare", "check that the changed version is the one your values select")
	}
	if os.WriteFile(old, oldRaw, 0o600) != nil || os.WriteFile(next, newRaw, 0o600) != nil {
		return fail(errWork)
	}

	args := append(append([]string{"compare"}, sidesArgs...), plan.Compare...)
	args = append(args, "--format", "json", "--fail-on", o.FailOn)
	var out, notes bytes.Buffer
	code := communityapp.RunCLI(ctx, args, &out, &notes, o.Version)
	if code == communityapp.ExitIntegrity {
		return fail(errors.New("the comparison failed the knowledge integrity check"))
	}
	var compared rendercompare.Report
	accepted := code == communityapp.ExitBlocked || code == communityapp.ExitUnknown || code == communityapp.ExitOK && o.FailOn != scanrun.FailOnUnknown
	if !accepted || json.Unmarshal(out.Bytes(), &compared) != nil || compared.Schema != rendercompare.Schema ||
		compared.Verdict != rendercompare.VerdictBlocked && compared.Verdict != rendercompare.VerdictUnknown {
		return none(o, stderr, "compare did not accept the renders (a side is at most 16 MiB and 256 documents)", "render one release at a time and give the renders to prufyx compare")
	}
	_, _ = stderr.Write(notes.Bytes())
	// The digests are of files of this run, which nobody has.
	compared.Inputs = []rendercompare.InputFile{}
	report := Report{Schema: Schema, Verdict: compared.Verdict, Step: plan.Note, RenderedWith: renderedWith, Comparison: &compared}
	if compared.Verdict == rendercompare.VerdictUnknown {
		report.NextStep = comparedNext(o, compared)
		compared.Headline += " Next step: " + report.NextStep + "."
	}
	return report, code, nil
}

// comparedNext is the one thing to do first about an UNKNOWN comparison.
func comparedNext(o Options, compared rendercompare.Report) string {
	for _, check := range compared.Checks {
		if len(check.Findings) > 0 {
			return "read each finding and do what it says, or check it by hand"
		}
	}
	switch {
	case !o.ClusterMatchesOld:
		return "if the cluster runs what the before folder renders, declare cluster-matches-old (flag --cluster-matches-old) and run again"
	case o.From == "" || o.Distribution == "":
		return "declare what the cluster runs now with from and distribution (flags --from and --distribution) and run again"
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

// renders runs the user's helm: the old side twice and the new side once. It
// gets the arguments of the plan, an empty kubeconfig and an empty environment
// but PATH. Its messages can quote values, so none is kept.
func renders(ctx context.Context, plan updaterender.Plan, dirs map[string]string) (string, [3][]byte, error) {
	var out [3][]byte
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
	run := func(limit int, args []string) ([]byte, bool, error) {
		limited, cancel := context.WithTimeout(ctx, helmLimit)
		defer cancel()
		cmd := exec.CommandContext(limited, helm, args...)
		cmd.Dir, cmd.WaitDelay = dirs["cwd"], 10*time.Second
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home, "KUBECONFIG=" + kubeconfig,
			"HELM_CACHE_HOME=" + home + "/cache", "HELM_CONFIG_HOME=" + home + "/config", "HELM_DATA_HOME=" + home + "/data",
			"HELM_PLUGINS=" + home + "/plugins", "HELM_REPOSITORY_CACHE=" + home + "/cache/repository",
			"HELM_REPOSITORY_CONFIG=" + home + "/config/repositories.yaml", "HELM_REGISTRY_CONFIG=" + home + "/config/registry.json",
		}
		stdout := &bounded{limit: limit}
		cmd.Stdout = stdout
		err := cmd.Run()
		if limited.Err() != nil {
			return nil, false, &refusal{"helm ran over the time limit", "render both versions yourself and give them to prufyx compare"}
		}
		return stdout.kept.Bytes(), stdout.over, err
	}
	for i, args := range [][]string{plan.Old, plan.Old, plan.New} {
		raw, over, err := run(maxRenderBytes, args)
		var refused *refusal
		switch {
		case errors.As(err, &refused):
			return "", out, refused
		case over:
			return "", out, &refusal{"a render is over 8 MiB", "render one release at a time and give the renders to prufyx compare"}
		case err != nil:
			return "", out, &refusal{"helm could not render the chart (a private or unreachable repository, a missing dependency or a values error)", "run helm template yourself to see its message"}
		}
		out[i] = raw
	}
	raw, _, err := run(64, []string{"version", "--short"})
	version := strings.Map(func(r rune) rune {
		if r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '+' || r == '-') {
			return r
		}
		return -1
	}, string(raw))
	if err != nil || version == "" {
		version = "of unknown version"
	}
	return version, out, nil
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
	case r.Comparison == nil:
		title += ": " + r.Reason + ". Next step: " + r.NextStep + "."
	case r.NextStep != "":
		title += ". Next step: " + r.NextStep + "."
	}
	out.WriteString(title + "\n")
	if r.Comparison != nil {
		inner := rendercompare.FormatHuman
		if markdown {
			inner = rendercompare.FormatMarkdown
		}
		body, err := rendercompare.Render(*r.Comparison, inner)
		if err != nil {
			return nil, err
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
