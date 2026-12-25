// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"strings"
	"testing"
)

func TestHelmReasonNamesTheClassOfTheError(t *testing.T) {
	for name, c := range map[string]struct{ stderr, want string }{
		"fail or required": {
			"coalesce.go:286: warning: x\nError: execution error at (loki/templates/validate.yaml:19:4): Please define a.b\n",
			helmOwnCheck,
		},
		"nil pointer": {
			`Error: template: a/templates/x.yaml:3:10: executing "a/templates/x.yaml" at <.Values.a.b>: nil pointer evaluating interface {}.b` + "\n",
			helmUnsetValue,
		},
		"dependency": {
			"Error: An error occurred while checking for chart dependencies: found in Chart.yaml, but missing in charts/ directory: common, redis\n",
			helmDependency,
		},
		"version":    {`Error: chart "loki" version "9.9.9" not found in https://charts.example.com/x repository` + "\n", helmNoVersion},
		"matching":   {`Error: chart "loki" matching 9.9.9 not found in example index. (try 'helm repo update')` + "\n", helmNoVersion},
		"schema":     {"Error: values don't meet the specifications of the schema(s) in the following chart(s):\nloki:\n", helmSchema},
		"empty":      {"", ""},
		"no error":   {"Zq8xLm2\n", ""},
		"unknown":    {"Error: something new: Zq8xLm2\n", ""},
		"conversion": {"Error: error converting YAML to JSON: yaml: line 3: Zq8xLm2\n", ""},
		// Only the first error line counts.
		"later line": {"Error: something new\nError: execution error at (a:1:1): x\n", ""},
		"long":       {"Error: execution error at (a:1:1): " + strings.Repeat("x", 100<<10), helmOwnCheck},
	} {
		if got := HelmReason([]byte(c.stderr)); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}
