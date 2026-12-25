// SPDX-License-Identifier: AGPL-3.0-only

package updatepr

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/imageidentity"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

// Statuses of an answer.
const (
	StatusPass    = "PASS"
	StatusBlocked = "BLOCKED"
	StatusUnknown = "UNKNOWN"
)

// ErrPath is a path or configuration file outside the base tree.
var ErrPath = errors.New("a path must be relative and stay inside the base tree")

const (
	title       = "Prufyx update check: "
	baseNote    = "Checked against the files of the base revision; other changes in this pull request were not read."
	maxFindings = 20
	maxText     = 400
)

// Options say what a reading is checked against.
type Options struct {
	// Root is the directory holding the base revision's files; Paths and
	// Config are relative to it. No path comes from the diff.
	Root   string
	Paths  []string
	Config string
	// Now is the evaluation instant; zero means the current time.
	Now time.Time
	// Run is the scan; nil is scanrun.Run.
	Run func(scanrun.Request, scanrun.Options) (scanrun.Result, error)
}

// Answer is the answer for one pull request. Lines are safe to print.
type Answer struct {
	Status string
	Lines  []string
}

// ExitCode is the scan's exit code for the status.
func (a Answer) ExitCode() int {
	switch a.Status {
	case StatusPass:
		return scanreport.ExitPass
	case StatusBlocked:
		return scanreport.ExitBlocked
	}
	return scanreport.ExitUnknown
}

// clean makes text safe for a terminal, a job log and a fenced block: no
// control characters, no fence and no workflow command.
func clean(text string) string {
	text = scanreport.Sanitize(text)
	if len(text) > maxText {
		text = strings.ToValidUTF8(text[:maxText], "") + "..."
	}
	text = strings.ReplaceAll(text, "`", "'")
	for strings.Contains(text, "::") {
		text = strings.ReplaceAll(text, "::", ": :")
	}
	return strings.ReplaceAll(text, "##", "# #")
}

func unknownAnswer(format string, args ...any) Answer {
	return Answer{Status: StatusUnknown, Lines: []string{clean(title + "UNKNOWN: " + fmt.Sprintf(format, args...))}}
}

// target is a step mapped to a project: chart is empty for application
// versions.
type target struct{ slug, chart, source, from, to string }

// The built-in identity tables; variables so that a test can break them.
var (
	chartTable = func() (*chartidentity.SourceTable, error) {
		sources, _, err := chartidentity.LoadEmbedded()
		return sources, err
	}
	imageTable = imageidentity.Load
)

// mapStep names the project of a step through the reviewed identity tables. A
// table that cannot be loaded is an integrity failure, never "not in the
// table".
func mapStep(step Step, now time.Time) (target, string, error) {
	broken := func() (target, string, error) {
		return target{}, "", fmt.Errorf("built-in identity table: %w", scanrun.ErrIntegrity)
	}
	if step.Kind != KindImage {
		if step.Repo == "" {
			return target{}, "the chart's repository is not in the diff", nil
		}
		table, err := chartTable()
		if err != nil || table == nil {
			return broken()
		}
		found, ok, err := table.ComponentFor(step.Repo, step.Name, now)
		if err != nil || !ok {
			return target{}, "the chart is not in the reviewed chart-source table", nil
		}
		return target{slug: found.Project, chart: step.Name, source: step.Repo, from: step.From, to: step.To}, "", nil
	}
	table, err := imageTable()
	if err != nil || table == nil {
		return broken()
	}
	before, after := table.Match(step.OldRef, now), table.Match(step.Ref, now)
	if after.Kind != imageidentity.KindMatched || before.Project != after.Project || !constraintengine.SameVersion(before.Version, step.From) || !constraintengine.SameVersion(after.Version, step.To) {
		return target{}, "the image and both tags are not identified by the reviewed image registry", nil
	}
	return target{slug: after.Project, from: step.From, to: step.To}, "", nil
}

func local(root, name string) (string, error) {
	if !filepath.IsLocal(name) || strings.HasPrefix(name, "-") {
		return "", ErrPath
	}
	return filepath.Join(root, name), nil
}

// Decide answers one diff. Its errors are ErrPath and the scan's integrity
// failure (scanrun.ErrIntegrity); everything else that cannot be answered is
// an UNKNOWN answer.
func Decide(diff []byte, o Options) (Answer, error) {
	paths := []string{}
	for _, name := range o.Paths {
		joined, err := local(o.Root, name)
		if err != nil {
			return Answer{}, err
		}
		paths = append(paths, joined)
	}
	if len(paths) == 0 {
		paths = []string{o.Root}
	}
	config := ""
	if o.Config != "" {
		joined, err := local(o.Root, o.Config)
		if err != nil {
			return Answer{}, err
		}
		config = joined
	}
	reading, err := Read(diff)
	if err != nil {
		return unknownAnswer("%s", err), nil
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var targets []target
	for _, step := range reading.Steps {
		mapped, reason, err := mapStep(step, now)
		if err != nil {
			return Answer{}, err
		}
		if reason != "" {
			return unknownAnswer("%s", reason), nil
		}
		if !slices.Contains(targets, mapped) {
			targets = append(targets, mapped)
		}
	}
	if len(targets) != 1 {
		return unknownAnswer("the pull request updates more than one component or step"), nil
	}
	t := targets[0]
	kind := t.slug + " " + t.from + " -> " + t.to + " (application version)"
	args := append([]string{}, paths...)
	args = append(args, "--from", t.slug+"="+t.from, "--to", t.slug+"="+t.to)
	if t.chart != "" {
		kind = t.slug + " chart " + t.chart + " " + t.from + " -> " + t.to + " (chart version)"
		args = append(args, "--chart", t.slug+"="+t.chart+"@"+t.source)
	}
	if config != "" {
		args = append(args, "--config", config)
	}
	request, err := scanrun.ParseArgs(args)
	if err != nil {
		return unknownAnswer("%s: the scan does not accept this update", kind), nil
	}
	request.Now = o.Now
	run := o.Run
	if run == nil {
		run = scanrun.Run
	}
	result, err := run(request, scanrun.Options{})
	if errors.Is(err, scanrun.ErrIntegrity) {
		return Answer{}, err
	}
	if err != nil {
		// The message may name files; it is not repeated here.
		return unknownAnswer("%s: the scan did not accept the base revision's files or this update", kind), nil
	}
	return answer(kind, t, reading.OtherChanges, result.Report), nil
}

// answer takes from the report only what is about the updated component.
func answer(kind string, t target, otherChanges bool, report scanreport.Report) Answer {
	// The report must be about this step: a configuration that declares the
	// component as a chart turns application versions into chart versions.
	asked := slices.ContainsFunc(report.Inventory, func(c scanreport.Component) bool {
		return c.Name == t.slug && constraintengine.SameVersion(c.Target, t.to) && c.Chart == t.chart
	})
	if !asked {
		return unknownAnswer("%s: the scan did not evaluate this step", kind)
	}
	var lines []string
	found := 0
	for _, finding := range report.Findings {
		if finding.Component != t.slug {
			continue
		}
		if found++; found > maxFindings {
			continue
		}
		lines = append(lines, "- "+finding.Title+" [rule "+finding.RuleID+", basis "+finding.Basis+"]", "  fix: "+finding.Fix)
		for _, source := range finding.Citations {
			lines = append(lines, fmt.Sprintf("  source: %s lines %d-%d", source.URL, source.StartLine, source.EndLine))
		}
	}
	var out Answer
	switch {
	case found > 0:
		out.Status = StatusBlocked
		if found > maxFindings {
			lines = append(lines, fmt.Sprintf("and %d more findings", found-maxFindings))
		}
	case report.Verdict == scanreport.VerdictPass && t.chart == "" && !otherChanges:
		out.Status = StatusPass
		lines = append([]string{report.Headline}, report.Omissions...)
	case report.Verdict == scanreport.VerdictPass:
		return unknownAnswer("%s: the pull request changes more than the version, so no pass is given", kind)
	default:
		return unknownAnswer("%s: no blocker in the checks that ran, but not every area was checked (%d gaps)", kind, len(report.Gaps))
	}
	for _, text := range append(append([]string{title + out.Status, kind}, lines...), baseNote) {
		out.Lines = append(out.Lines, clean(text))
	}
	return out
}
