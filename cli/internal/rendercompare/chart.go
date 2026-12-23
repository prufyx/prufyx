// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/chartstep/valuechecks"
)

// ChartPackage is one unpacked chart package and the digest of its file.
type ChartPackage struct {
	SHA256 string
	Files  valuechecks.Chart
	// Unread says why the package was not read, or "". The chart checks are
	// then not done.
	Unread string
}

// Charts are the two published packages.
type Charts struct{ Old, New ChartPackage }

// ValuesFile is one values file of the user.
type ValuesFile struct {
	Name, SHA256 string
	Raw          []byte
}

var valueWords = map[valuechecks.Reason]string{
	valuechecks.NotRendered:             "the chart is read as text and not rendered, so nothing found is no answer",
	valuechecks.ChartUnreadable:         "a chart cannot be read",
	valuechecks.DefaultsUnreadable:      "the default values of a chart cannot be read",
	valuechecks.NoTemplates:             "a chart has no template",
	valuechecks.TemplateUnreadable:      "a template cannot be read",
	valuechecks.ValuesEmpty:             "a values file sets no key",
	valuechecks.ValuesUnreadable:        "a values file is not one plain YAML mapping",
	valuechecks.Subchart:                "keys of a subchart or global keys",
	valuechecks.DependencyNotRead:       "a dependency is not carried unpacked",
	valuechecks.WholeObject:             "keys read through a use of a whole object",
	valuechecks.TemplatedKey:            "the chart builds keys or templates while it renders",
	valuechecks.NotReadByInstalled:      "keys the installed chart is not seen to read either",
	valuechecks.ReadOnlyInString:        "keys the installed chart names in a string it may or may not evaluate",
	valuechecks.NotesOnly:               "keys named by the notes of the new chart",
	valuechecks.TooManyReads:            "a chart reads more than is kept",
	valuechecks.NullValue:               "keys set to null",
	valuechecks.SchemaAbsent:            "the new chart carries no values schema",
	valuechecks.SchemaUnreadable:        "the values schema cannot be read",
	valuechecks.SchemaNotFollowed:       "parts of the schema that are not followed",
	valuechecks.SchemaRefusesDefault:    "keys the schema refuses in the chart's own defaults",
	valuechecks.SchemaValuesNotChecked:  "key names are compared with the schema; types, required keys and allowed values are not",
	valuechecks.NoKubeVersion:           "the new chart states no kubeVersion",
	valuechecks.ConstraintNotUnderstood: "the new chart's kubeVersion has a form that is not read",
	valuechecks.SubchartKubeVersion:     "a subchart states a kubeVersion of its own, which is not read",
	valuechecks.VersionPreRelease:       "the Kubernetes version reads as a pre-release",
	valuechecks.VersionPatchNotGiven:    "the answer depends on the patch version",
}

// gapList collects the gaps of one rule over all runs, each once.
type gapList struct {
	seen     map[valuechecks.Gap]bool
	order    []valuechecks.Reason
	count    map[valuechecks.Reason]int
	examples map[valuechecks.Reason][]string
}

func (l *gapList) add(c *comparison, gap valuechecks.Gap) {
	if l.seen == nil {
		l.seen, l.count, l.examples = map[valuechecks.Gap]bool{}, map[valuechecks.Reason]int{}, map[valuechecks.Reason][]string{}
	}
	if l.seen[gap] {
		return
	}
	l.seen[gap] = true
	if !slices.Contains(l.order, gap.Reason) {
		l.order = append(l.order, gap.Reason)
	}
	if gap.Path == "" || gap.Path == "kubeVersion" {
		return
	}
	l.count[gap.Reason]++
	if len(l.examples[gap.Reason]) < maxExamples {
		l.examples[gap.Reason] = append(l.examples[gap.Reason], c.keyPath(gap.Path))
	}
}

func (l *gapList) report(check *Check) {
	for _, reason := range l.order {
		words := valueWords[reason]
		if words == "" {
			words = string(reason)
		}
		if l.count[reason] > 0 {
			words += fmt.Sprintf(": %d (%s)", l.count[reason], strings.Join(l.examples[reason], "; "))
		}
		check.notDone("%s", words)
	}
}

// keyPath shows a values key path. It is a name of the user's file, so
// --redact replaces it.
func (c *comparison) keyPath(path string) string {
	return c.private(strings.ReplaceAll(path, `"`, ""))
}

// chartPlace words a place in a chart or in a values file.
func (c *comparison) chartPlace(what string, p valuechecks.Position) string {
	out := what
	if p.File != "" && p.File != "values" {
		out += " " + c.private(p.File)
	}
	if p.Line > 0 {
		out += fmt.Sprintf(" line %d", p.Line)
	}
	return out
}

func chartCheck(id, name string, c *comparison) (Check, bool) {
	check := Check{ID: id, Name: name, Done: true}
	if c.in.Charts == nil {
		check.Done, check.State = false, StateNotAsked
		check.Reasons = []string{"not asked: no chart package was given (--old-chart and --new-chart)"}
		return check, false
	}
	for _, chart := range []ChartPackage{c.in.Charts.Old, c.in.Charts.New} {
		if chart.Unread != "" {
			check.notDone("%s", chart.Unread)
			return check, false
		}
	}
	return check, true
}

func (c *comparison) valueChecks(values []byte) (valuechecks.Result, error) {
	result, err := valuechecks.Compare(valuechecks.Input{
		Old: c.in.Charts.Old.Files, New: c.in.Charts.New.Files, Values: values, Kubernetes: c.in.To,
	})
	if errors.Is(err, valuechecks.ErrInput) {
		return result, refusal(err.Error())
	}
	return result, err
}

// kubeVersion is the check of the Kubernetes version the new chart needs. It
// needs no values.
func kubeVersion(c *comparison) (Check, error) {
	check, asked := chartCheck("kube-version", "the new chart needs a newer Kubernetes", c)
	if !asked {
		return check, nil
	}
	result, err := c.valueChecks(nil)
	if err != nil {
		return Check{}, err
	}
	var gaps gapList
	for _, gap := range result.NotChecked {
		if gap.Rule == valuechecks.RuleKubeVersion {
			gaps.add(c, gap)
		}
	}
	gaps.report(&check)
	for _, f := range result.Findings {
		if f.Rule != valuechecks.RuleKubeVersion {
			continue
		}
		check.Findings = append(check.Findings, Finding{
			Blocked: true, Object: Object{Kind: "Chart", Name: "new"}, Field: "kubeVersion",
			Message: "the new chart's kubeVersion does not admit Kubernetes " + c.in.To + ": helm refuses to install or upgrade it",
			Places:  []string{c.chartPlace("new chart", f.New)},
			Action:  "upgrade Kubernetes first, or choose a chart version that admits it",
		})
	}
	return check, nil
}

// valueRule runs one rule over the values files, each read by itself.
// A rule may block only when refuses is set, the values are declared complete
// and given in one file, and the chart was read.
func valueRule(c *comparison, id, name, rule, message, action string, refuses bool) (Check, error) {
	check, asked := chartCheck(id, name, c)
	if !asked {
		return check, nil
	}
	if len(c.in.Values) == 0 {
		check.notDone("no values file was given (--helm-values)")
		return check, nil
	}
	if !c.in.ValuesComplete {
		check.notDone("it is not declared that the values files are all the values you set (--helm-values-complete)")
	}
	var gaps gapList
	seen := map[string]bool{}
	for index, values := range c.in.Values {
		result, err := c.valueChecks(values.Raw)
		if err != nil {
			return Check{}, err
		}
		blocks := refuses && c.in.ValuesComplete && len(c.in.Values) == 1
		for _, gap := range result.NotChecked {
			if gap.Rule != rule {
				continue
			}
			gaps.add(c, gap)
			switch gap.Reason {
			case valuechecks.ChartUnreadable, valuechecks.DefaultsUnreadable, valuechecks.SchemaUnreadable, valuechecks.DependencyNotRead:
				blocks = false
			}
		}
		for _, f := range result.Findings {
			if f.Rule != rule || seen[f.Path] {
				continue
			}
			seen[f.Path] = true
			places := []string{c.chartPlace(fmt.Sprintf("values file %d", index+1), f.Values)}
			if f.Old.Present {
				places = append(places, c.chartPlace("old chart", f.Old))
			}
			if f.New.Present {
				places = append(places, c.chartPlace("new chart", f.New))
			}
			text := message
			if len(c.in.Values) > 1 {
				text += " (a later values file may override it)"
			}
			check.Findings = append(check.Findings, Finding{
				Blocked: blocks, Object: Object{Kind: "Chart", Name: "new"}, Field: c.keyPath(f.Path), Message: text, Places: places, Action: action,
			})
		}
	}
	gaps.report(&check)
	return check, nil
}

func valuesSchema(c *comparison) (Check, error) {
	return valueRule(c, "values-schema", "the new values schema and your values", valuechecks.RuleValuesSchema,
		"you set this key and the new chart's values schema does not allow it",
		"remove or rename the key, and render the new version with your values", true)
}

func droppedValues(c *comparison) (Check, error) {
	return valueRule(c, "dropped-values", "values you set that are no longer read", valuechecks.RuleDroppedValue,
		"you set this value; the installed chart reads it and the new chart is not seen to read it",
		"look in the new chart's values for where this setting went", false)
}
