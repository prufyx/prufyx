// SPDX-License-Identifier: AGPL-3.0-only

package checkchange

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/communityapp"
	"github.com/prufyx/prufyx/cli/internal/rendercompare"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
	"github.com/prufyx/prufyx/cli/internal/updaterender"
)

// One planned step speaks for the file that holds it and for nothing else.
// Every other changed file of which it cannot be said that it holds no upgrade
// step is named, and nothing lowers the verdict but --fail-on none.

// maxServed bounds the changed manifests that are held against the target.
const maxServed = 200

// listed is what a report names of files: at most maxUnchecked, or only their
// number under --redact.
func listed(files []string, redact bool) []string {
	switch n := len(files); {
	case redact && n == 1:
		return []string{"1 file, names withheld"}
	case redact && n > 1:
		return []string{strconv.Itoa(n) + " files, names withheld"}
	case n > maxUnchecked:
		return append(files[:maxUnchecked:maxUnchecked], "and "+strconv.Itoa(n-maxUnchecked)+" more")
	}
	return files
}

// lockOfStep says that the lock file beside the planned dependency differs in
// nothing but that dependency, its digest and its time.
func lockOfStep(name string, sides [2]folder, plan updaterender.Plan) bool {
	if plan.Dependency == "" || name != path.Join(path.Dir(plan.File), "Chart.lock") {
		return false
	}
	var read [2]map[string]field
	for i, side := range sides {
		if side.entries[name].kind != regular {
			return false
		}
		raw, err := side.read(name)
		if err != nil {
			return false
		}
		var ok bool
		if read[i], ok = values(raw); !ok {
			return false
		}
	}
	if len(read[0]) != len(read[1]) {
		return false
	}
	for at, old := range read[0] {
		next, ok := read[1][at]
		switch {
		case !ok:
			return false
		case next.value == old.value, at == `0/"digest"`, at == `0/"generated"`:
			continue
		}
		entry, isVersion := strings.CutSuffix(at, `/"version"`)
		if !isVersion || !strings.HasPrefix(entry, `0/"dependencies"/`) || read[0][entry+`/"name"`].value != plan.Dependency ||
			old.value != plan.Was || next.value != plan.Now {
			return false
		}
	}
	return true
}

// stepOnly says that the planned file, when it is a Chart.yaml, differs in
// nothing but the planned dependency and the chart's own version. The planner
// takes no note of its appVersion, which templates can use as an image tag.
func stepOnly(name string, sides [2]folder, plan updaterender.Plan) bool {
	if path.Base(name) != "Chart.yaml" {
		return true
	}
	var read [2]map[string]field
	for i, side := range sides {
		raw, err := side.read(name)
		if err != nil {
			return false
		}
		var ok bool
		if read[i], ok = values(raw); !ok {
			return false
		}
	}
	if len(read[0]) != len(read[1]) {
		return false
	}
	for at, old := range read[0] {
		next, ok := read[1][at]
		switch {
		case !ok:
			return false
		case next.value == old.value, at == `0/"version"`:
			continue
		}
		if !strings.HasPrefix(at, `0/"dependencies"/`) || !strings.HasSuffix(at, `/"version"`) || old.value != plan.Was || next.value != plan.Now {
			return false
		}
	}
	return true
}

// declaredOf are the declarations compare takes for a plain manifest: those of
// the plan, or else the caller's.
func declaredOf(o Options, plan updaterender.Plan) []string {
	// Without a plan the configuration file says what it says for a step. One
	// that gives nothing leaves the flags; unstepped says so.
	if plan.File == "" && o.Config != "" {
		if configured, err := configured(o); err == nil {
			return configured
		}
	}
	return flagged(o, plan)
}

// configured are the declarations of the caller and of the configuration file,
// which is read from the before folder.
func configured(o Options) ([]string, error) {
	return updaterender.Declarations(updaterender.Options{
		Root: o.Before, Config: o.Config, To: o.To, From: o.From, Distribution: o.Distribution, TargetOptional: true,
	})
}

// flagged are the declarations of the plan, or else of the flags alone.
func flagged(o Options, plan updaterender.Plan) []string {
	var out []string
	for i := 0; i+1 < len(plan.Compare); i++ {
		if slices.Contains([]string{"--to", "--from", "--distribution"}, plan.Compare[i]) {
			out = append(out, plan.Compare[i], plan.Compare[i+1])
		}
	}
	if plan.File != "" {
		return out
	}
	for _, one := range [][2]string{{"--to", o.To}, {"--from", o.From}} {
		for _, line := range strings.Split(one[1], "\n") {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, "kubernetes=") {
				out = append(out, one[0], line)
			}
		}
	}
	if o.Distribution != "" {
		out = append(out, "--distribution", o.Distribution)
	}
	return out
}

// The words before a line about one finding of unserved.
const (
	notServedBy = "not served by the target, "
	removedBy   = "removed by the target, "
)

// heldNote is the line on standard error for what lines name: RemovedUsed only
// where none of them is about an API version.
func heldNote(lines []string) string {
	if len(lines) > 0 && !slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, notServedBy) }) {
		return RemovedUsed
	}
	return NotServed
}

func heldBy(finding rendercompare.Finding) string {
	if finding.Field == rendercompare.FieldAPIVersion {
		return notServedBy
	}
	return removedBy
}

// unserved are the findings of a comparison about API versions the target does
// not serve and other things it removed. A rule that blocks one makes it no
// less so.
func unserved(compared rendercompare.Report) []rendercompare.Finding {
	var out []rendercompare.Finding
	for _, check := range compared.Checks {
		if check.ID == "api-versions" {
			out = append(out, check.Findings...)
		}
	}
	return out
}

// served holds each changed manifest of files against the target, as a plain
// file. It only raises: lines name the manifests on an API version the target
// does not serve, blocked says that a rule decides one of them, and missed are
// the manifests that could not be held against it.
func served(ctx context.Context, o Options, sides [2]folder, files, declared []string) (lines []string, blocked bool, missed []string, _ error) {
	if !slices.Contains(declared, "--to") {
		return nil, false, nil, nil
	}
	work, err := os.MkdirTemp("", "prufyx-served-")
	if err != nil {
		return nil, false, nil, errWork
	}
	defer os.RemoveAll(work)
	old, next := filepath.Join(work, "old.yaml"), filepath.Join(work, "new.yaml")
	// The other side only has to be there: the answer read is about the new one.
	if os.WriteFile(old, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: prufyx-none}\n"), 0o600) != nil {
		return nil, false, nil, errWork
	}
	ran := 0
	for _, name := range files {
		ext := strings.ToLower(path.Ext(name))
		if e, ok := sides[1].entries[name]; !ok || e.kind != regular || !yamlName(name) && ext != ".json" {
			continue
		}
		raw, err := sides[1].read(name)
		if err != nil {
			return nil, false, nil, err
		}
		if !bytes.Contains(raw, []byte("apiVersion")) {
			continue
		}
		manifest := manifestAPI.Match(raw) && manifestKind.Match(raw)
		if ran++; ran > maxServed {
			if manifest {
				missed = append(missed, name)
			}
			continue
		}
		if os.WriteFile(next, raw, 0o600) != nil {
			return nil, false, nil, errWork
		}
		args := append([]string{"compare", "--old", old, "--new", next, "--plain-files", "--format", "json", "--fail-on", scanrun.FailOnNone}, declared...)
		var out bytes.Buffer
		// A file compare does not accept stays a file that was not compared.
		code := communityapp.RunCLI(ctx, args, &out, io.Discard, o.Version)
		if code == communityapp.ExitIntegrity {
			return nil, false, nil, fmt.Errorf("the comparison failed the knowledge integrity check")
		}
		var compared rendercompare.Report
		if json.Unmarshal(out.Bytes(), &compared) != nil || compared.Schema != rendercompare.Schema {
			if manifest {
				missed = append(missed, name)
			}
			continue
		}
		file := name
		if o.Redact {
			file = "a changed file"
		}
		findings := unserved(compared)
		for _, finding := range findings {
			lines = append(lines, heldBy(finding)+file+": "+finding.Message)
			blocked = blocked || finding.Blocked
		}
		// Under --fail-on none any other exit than 0 says the same.
		if len(findings) == 0 && code != communityapp.ExitOK {
			lines = append(lines, notServedBy+file+": an API version of it")
		}
	}
	// The lines about API versions come first, so that a cut list keeps them.
	slices.SortStableFunc(lines, func(a, b string) int {
		rank := func(line string) int {
			if strings.HasPrefix(line, notServedBy) {
				return 0
			}
			return 1
		}
		return rank(a) - rank(b)
	})
	if len(lines) > maxUnchecked {
		lines = lines[:maxUnchecked]
	}
	return lines, blocked, missed, nil
}

// unstepped is a change with no upgrade step. With a target, the changed
// manifests still have to use API versions it serves.
func unstepped(ctx context.Context, o Options, sides [2]folder, unchecked []string, stderr io.Writer) (Report, error) {
	lines, blocked, missed, err := served(ctx, o, sides, unchecked, declaredOf(o, updaterender.Plan{}))
	if err != nil {
		return Report{}, err
	}
	// A configuration file that gives no declarations is no pass of a changed
	// manifest, as it is none of a step.
	var unread error
	if o.Config != "" && len(unchecked) > 0 {
		_, unread = configured(o)
	}
	if len(lines) == 0 && len(missed) == 0 && unread == nil {
		return noStep(unchecked, o.Redact), nil
	}
	reason, next := "a changed manifest cannot be held against the target", "check the change of that file by hand"
	if unread != nil {
		reason, next = unread.Error(), updaterender.NextStep(unread.Error())
	}
	switch {
	case len(lines) == 0:
	case heldNote(lines) == RemovedUsed:
		reason, next = "the new side uses something the target removed", "change what each line names and run again"
	default:
		reason, next = "the new side uses an API version the target does not serve", "move those objects to a served API version and run again"
	}
	report, err := none(stderr, reason, next)
	if len(missed) > 0 {
		report.Step = append(report.Step, "not compared: "+strings.Join(listed(missed, o.Redact), ", "))
	}
	if len(lines) > 0 {
		fmt.Fprintln(stderr, heldNote(lines))
		report.notServed = true
		report.Step = append(report.Step, lines...)
		if blocked {
			report.Verdict = rendercompare.VerdictBlocked
		}
	}
	return report, err
}

// wholeFolder are the files that make a tool read a folder as more than the
// manifests it holds.
var wholeFolder = []string{"Chart.yaml", "kustomization.yaml", "kustomization.yml", "Kustomization"}

// below says that name is the folder dir or lies in it.
func below(name, dir string) bool {
	return dir == "." || name == dir || strings.HasPrefix(name, dir+"/")
}

// fed are the changed files, the planned one left aside, that a source of the
// application which is not rendered can read. A folder that is a chart or a
// kustomization, holds Jsonnet or is reached through or holds a link can read
// any file.
func fed(sides [2]folder, plan updaterender.Plan) []string {
	reach := plan.UnreadReach
	all := reach.Any
	for _, dir := range reach.Dirs {
		for _, side := range sides {
			for name, e := range side.entries {
				ext := path.Ext(name)
				switch {
				case (e.kind == link || e.kind == special) && (below(name, dir) || below(dir, name)):
					all = true
				case below(name, dir) && (ext == ".jsonnet" || ext == ".libsonnet"):
					all = true
				}
			}
			for _, marker := range wholeFolder {
				if _, ok := side.entries[path.Join(dir, marker)]; ok {
					all = true
				}
			}
		}
	}
	changed := map[string]bool{}
	for i, side := range sides {
		for name, e := range side.entries {
			if other, ok := sides[1-i].entries[name]; ok && other == e || name == plan.File {
				continue
			}
			if all || slices.Contains(reach.Files, name) || slices.ContainsFunc(reach.Dirs, func(dir string) bool { return below(name, dir) }) {
				changed[name] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(changed))
}

// beside adds to a report what the step did not cover.
func beside(ctx context.Context, o Options, sides [2]folder, plan updaterender.Plan, unchecked, doubts []string, report Report, stderr io.Writer) (Report, error) {
	var rest []string
	for _, name := range doubts {
		covered := name == plan.File && stepOnly(name, sides, plan) || name != plan.File && lockOfStep(name, sides, plan)
		// The step was planned with the chart's own version as it was before.
		if report.Compared && covered && name == plan.File {
			var err error
			if covered, err = ownVersionUnused(name, sides); err != nil {
				return Report{}, err
			}
		}
		if !report.Compared || !covered {
			rest = append(rest, name)
		}
	}
	// What an unread source can read and the change touched was not compared,
	// whether or not it holds a version.
	touched := fed(sides, plan)
	rest = append(rest, touched...)
	slices.Sort(rest)
	rest = slices.Compact(rest)
	declared := declaredOf(o, plan)
	// A file of rest already fails, also one the target could not be asked about.
	lines, blocked, _, err := served(ctx, o, sides, rest, declared)
	if err != nil {
		return Report{}, err
	}
	// A file that changed without a version change is held against the target as
	// when it is the whole change. It has its own maxServed, so that neither list
	// takes the other one's.
	unchecked = slices.DeleteFunc(unchecked, func(name string) bool { return name == plan.File || slices.Contains(touched, name) })
	more, blockedToo, missed, err := served(ctx, o, sides, unchecked, declared)
	if err != nil {
		return Report{}, err
	}
	lines, blocked = append(lines, more...), blocked || blockedToo
	if len(lines) > maxUnchecked {
		lines = lines[:maxUnchecked]
	}
	// What the target could not be asked about is not compared.
	unchecked = slices.DeleteFunc(unchecked, func(name string) bool { return slices.Contains(missed, name) })
	rest = append(rest, missed...)
	slices.Sort(rest)
	rest = slices.Compact(rest)
	if len(lines) > 0 {
		fmt.Fprintln(stderr, heldNote(lines))
		report.notServed = true
		report.Step = append(report.Step, lines...)
		if blocked {
			report.Verdict = rendercompare.VerdictBlocked
		}
	}
	if !report.Compared {
		if len(rest) > 0 {
			report.Step = append(report.Step, "not compared: "+strings.Join(listed(rest, o.Redact), ", "))
		}
		return report, nil
	}
	if len(unchecked) > 0 {
		report.Unchecked = listed(unchecked, o.Redact)
	}
	if len(rest) > 0 {
		report.NotCompared = listed(rest, o.Redact)
		report.NextStep = "check by hand the change of the files that were not compared"
	}
	return report, nil
}
