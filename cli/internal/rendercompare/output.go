// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Formats of a report.
const (
	FormatHuman    = "human"
	FormatMarkdown = "markdown"
	FormatJSON     = "json"
)

// notCoveredLine counts, by kind, the objects no check of fields read.
// "nothing" is said only when every application was checked too.
func (r Report) notCoveredLine() string {
	counted := func(kinds []KindCount) string {
		counts := make([]string, 0, len(kinds))
		for _, kind := range kinds {
			counts = append(counts, fmt.Sprintf("%d %s", kind.Count, kind.Kind))
		}
		return strings.Join(counts, ", ")
	}
	var parts []string
	if len(r.NotRead) > 0 {
		parts = append(parts, counted(r.NotRead)+" (kinds the check of fields that may not change does not know: not checked)")
	}
	if len(r.NotCovered) > 0 {
		parts = append(parts, counted(r.NotCovered)+" (custom resources: fields that may not change and API versions are checked for built-in kinds only)")
	}
	if len(parts) == 0 {
		// "nothing" here would read as a pass.
		if r.noneToCheck {
			return "Not covered: the programs themselves, as no image or option of a container changes."
		}
		if r.Unchecked != "" {
			return "Not covered: the applications that were not checked (see above)."
		}
		return "Not covered: nothing."
	}
	return "Not covered: " + strings.Join(parts, "; ") + "."
}

func place(p *Place) string {
	if p == nil {
		return "not written"
	}
	if p.File != "" {
		return fmt.Sprintf("%s document %d line %d", p.File, p.Document, p.Line)
	}
	return fmt.Sprintf("document %d line %d", p.Document, p.Line)
}

func orAbsent(image string) string {
	if image == "" {
		return "not written"
	}
	return image
}

// Render writes the report as text, Markdown or JSON.
func Render(r Report, format string) ([]byte, error) {
	if format == FormatJSON {
		out, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(out, '\n'), nil
	}
	if format != FormatHuman && format != FormatMarkdown {
		return nil, fmt.Errorf("unknown format")
	}
	markdown := format == FormatMarkdown
	var out bytes.Buffer
	line := func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", args...) }
	heading := func(text string) {
		if markdown {
			line("\n## %s\n", text)
			return
		}
		line("\n%s:", text)
	}
	// What changes comes first, then what was checked, then what was not.
	if markdown {
		line("# %s\n", r.Opening)
		line("%s\n", r.Headline)
	} else {
		line("%s", r.Opening)
		line("%s", r.Headline)
	}
	line("%s", r.ChecksDone)
	if r.PartlyApplied != "" {
		line("\n%s", r.PartlyApplied)
	}
	for _, note := range r.Notes {
		line("\nNote: %s.", note)
	}
	line("")
	for _, text := range []string{r.Checked, r.NotAnswered, r.notCoveredLine()} {
		if text != "" {
			line("%s", text)
		}
	}
	oldSide, newSide := "old render", "new render"
	if r.Declared.PlainFiles {
		oldSide, newSide = "old files", "new files"
	}
	if len(r.Changes) > 0 {
		heading("Changed (a change is not a finding)")
		for _, change := range r.Changes {
			line("- %s", change.What)
			line("  next: %s", change.Next)
		}
	}
	findings := false
	for _, check := range r.Checks {
		for _, f := range check.Findings {
			if !findings {
				heading("Findings")
				findings = true
			}
			mark := ""
			if f.Blocked {
				mark = "BLOCKED: "
			}
			line("- %s%s, %s", mark, f.Object, f.Field)
			line("  %s", f.Message)
			// A side the finding is not read from may hold what it is about: it
			// is not called unwritten.
			read := oldSide
			if f.readFrom == "new" {
				read = newSide
			}
			at := func(p *Place) string {
				if p == nil && f.readFrom != "" {
					return "no line given"
				}
				return place(p)
			}
			from := func(side string, p *Place) string {
				if p == nil && f.readFrom != "" && side != read {
					return at(p) + " (this finding is read from the " + read + ")"
				}
				return at(p)
			}
			line("  %s: %s; %s: %s", oldSide, from(oldSide, f.Old), newSide, from(newSide, f.New))
			if f.DeclaredEvidence != "" {
				line("  %s", f.DeclaredEvidence)
			}
			if f.Template != "" {
				line("  template: %s", f.Template)
			}
			if f.Source != "" {
				line("  source: %s", f.Source)
			}
			if f.Action != "" {
				line("  do: %s", strings.ReplaceAll(f.Action, "\n", "\n      "))
			}
		}
	}
	heading("Checks")
	var open []string
	for _, check := range r.Checks {
		switch check.State {
		case StateNotDone:
			open = append(open, check.Name)
		case StatePart:
			open = append(open, check.Name+" (in part)")
		}
		line("- %s: %s", check.Name, check.State)
		for _, reason := range check.Reasons {
			line("  - %s", strings.ReplaceAll(reason, "\n", "\n    "))
		}
		for _, note := range check.Notes {
			line("  - %s", note)
		}
		for _, image := range check.Images {
			line("  - %s, container %s: %s -> %s", image.Object, image.Container, orAbsent(image.Before), orAbsent(image.After))
		}
	}
	if len(r.NotCovered) > 0 {
		heading("Custom resources not covered")
		for _, kind := range r.NotCovered {
			line("- %s (%s), %d: %s", kind.Kind, kind.Group, kind.Count, strings.Join(kind.Names, "; "))
		}
	}
	notDone := strings.Join(open, "; ")
	switch {
	case notDone != "":
	case r.noneToCheck:
		notDone = "the application rules, which had nothing to ask"
	case r.Unchecked != "":
		notDone = "the applications that were not checked"
	default:
		notDone = "nothing"
	}
	line("\nNot done: %s.", notDone)
	line("\nNot checked: %s.", strings.Join(r.NotChecked, "; "))
	return out.Bytes(), nil
}
