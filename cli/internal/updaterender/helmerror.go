// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"regexp"
	"strings"
)

// Helm's messages can quote values, and a chart can rewrite a value before it
// quotes it, so no rule that hides text is safe. HelmReason therefore returns
// only one of these fixed lines.
const (
	helmOwnCheck   = "the chart stopped the render with a check of its own (fail or required)"
	helmUnsetValue = "a template of the chart reads a field of something that is empty (an unset value or a cluster lookup)"
	helmDependency = "a chart dependency is not in the charts folder"
	helmNoVersion  = "the chart, or this version of it, is not in the chart repository"
	helmSchema     = "the values do not match the schema of the chart"
)

var helmClasses = []struct {
	form   *regexp.Regexp
	reason string
}{
	{regexp.MustCompile(`^Error: execution error at \(`), helmOwnCheck},
	{regexp.MustCompile(`^Error: template: .*: nil pointer evaluating `), helmUnsetValue},
	{regexp.MustCompile(`^Error: .*found in Chart\.yaml, but missing in charts/ directory: `), helmDependency},
	{regexp.MustCompile(`^Error: chart "[^"]*" (version "[^"]*" |matching \S+ )?not found in `), helmNoVersion},
	{regexp.MustCompile(`^Error: values don't meet the specifications of the schema`), helmSchema},
}

const (
	errorStart = "Error: "
	// helmSaidKept is how much of the end of the standard error is kept: helm
	// prints its error last.
	helmSaidKept = 32 << 10
)

// HelmSaid takes the standard error of one "helm template". It keeps its end
// and counts, over all of it, the lines that start as helm's error does. The
// zero value is ready.
type HelmSaid struct {
	tail []byte
	// errors is the number of those lines; matched is how far the current line
	// matches their start, -1 when it cannot any more.
	errors, matched int
	// cut: the tail starts in the middle of a line.
	cut bool
}

func (s *HelmSaid) Write(p []byte) (int, error) {
	for _, c := range p {
		switch {
		case c == '\n':
			s.matched = 0
		case s.matched < 0:
		case c != errorStart[s.matched]:
			s.matched = -1
		case s.matched == len(errorStart)-1:
			s.errors, s.matched = s.errors+1, -1
		default:
			s.matched++
		}
	}
	s.tail = append(s.tail, p...)
	if drop := len(s.tail) - helmSaidKept; drop > 0 {
		s.cut = s.tail[drop-1] != '\n'
		s.tail = append(s.tail[:0], s.tail[drop:]...)
	}
	return len(p), nil
}

// Reason is the class of helm's error, or "" for an error of no known class.
// No part of the standard error is in the answer. A chart's warnings can carry
// a line a value wrote, so with more than one error line there is no class.
func (s *HelmSaid) Reason() string {
	if s.errors != 1 {
		return ""
	}
	lines := strings.Split(string(s.tail), "\n")
	if s.cut {
		lines = lines[1:]
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, errorStart) {
			continue
		}
		for _, class := range helmClasses {
			if class.form.MatchString(line) {
				return class.reason
			}
		}
	}
	return ""
}

// HelmReason is the Reason of a standard error that is held whole.
func HelmReason(stderr []byte) string {
	var said HelmSaid
	_, _ = said.Write(stderr)
	return said.Reason()
}
