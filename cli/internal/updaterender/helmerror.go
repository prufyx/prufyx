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
	helmUnsetValue = "a template of the chart reads a value that is not set"
	helmDependency = "a chart dependency is not in the charts folder"
	helmNoVersion  = "the chart version is not in the chart repository"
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

// HelmReason is the class of the error of a failed "helm template", read from
// its standard error, or "" for an error of no known class. No part of the
// standard error is in the answer.
func HelmReason(stderr []byte) string {
	for _, line := range strings.Split(string(stderr), "\n") {
		if !strings.HasPrefix(line, "Error: ") {
			continue
		}
		for _, class := range helmClasses {
			if class.form.MatchString(line) {
				return class.reason
			}
		}
		break
	}
	return ""
}
