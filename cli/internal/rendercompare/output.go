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

// notCoveredLine counts the custom resources by kind.
func (r Report) notCoveredLine() string {
	if len(r.NotCovered) == 0 {
		return "Not covered: nothing."
	}
	counts := make([]string, 0, len(r.NotCovered))
	for _, kind := range r.NotCovered {
		counts = append(counts, fmt.Sprintf("%d %s", kind.Count, kind.Kind))
	}
	return "Not covered: " + strings.Join(counts, ", ") + " (custom resources: fields that may not change and API versions are checked for built-in kinds only)."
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
	if markdown {
		line("# %s", r.Headline)
	} else {
		line("%s", r.Headline)
	}
	if markdown {
		line("")
	}
	line("%s", r.ChecksDone)
	for _, note := range r.Notes {
		line("\nNote: %s.", note)
	}
	line("\n%s", r.notCoveredLine())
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
			if len(f.Places) > 0 {
				line("  %s", strings.Join(f.Places, "; "))
			} else {
				line("  old render: %s; new render: %s", place(f.Old), place(f.New))
			}
			if f.Template != "" {
				line("  template: %s", f.Template)
			}
			if f.Source != "" {
				line("  source: %s", f.Source)
			}
			if f.Action != "" {
				line("  do: %s", f.Action)
			}
		}
	}
	heading("Checks")
	var open []string
	for _, check := range r.Checks {
		if check.State == StateNotDone {
			open = append(open, check.Name)
		}
		line("- %s: %s", check.Name, check.State)
		for _, reason := range check.Reasons {
			line("  - %s", reason)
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
	if notDone == "" {
		notDone = "nothing"
	}
	line("\nNot done: %s.", notDone)
	line("\nNot checked: %s.", strings.Join(r.NotChecked, "; "))
	return out.Bytes(), nil
}
