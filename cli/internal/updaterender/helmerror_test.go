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
		// A warning can carry a line a value wrote: with two there is no class.
		"forged first":  {"warning: x\nError: values don't meet the specifications of the schema\nError: execution error at (a:1:1): x\n", ""},
		"forged second": {"Error: execution error at (a:1:1): x\nError: values don't meet the specifications of the schema\n", ""},
		// The first line of an error longer than what is kept is lost.
		"long":          {"Error: execution error at (a:1:1): " + strings.Repeat("x", 100<<10), ""},
		"long warnings": {strings.Repeat("warning: x\n", 10<<10) + "Error: execution error at (a:1:1): x\n", helmOwnCheck},
		// A forged line far before the end still counts.
		"forged far before": {"Error: execution error at (a:1:1): x\n" + strings.Repeat("warning: x\n", 10<<10) + "Error: something new\n", ""},
		// The cut makes no line start of the middle of a line.
		"cut inside a line": {"Error: something new\n" + strings.Repeat("x", 100) + "Error: execution error at (" + strings.Repeat("x", 32<<10-len("Error: execution error at (")), ""},
	} {
		if got := HelmReason([]byte(c.stderr)); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

// The messages arrive in pieces of any size.
func TestHelmSaidReadsPieces(t *testing.T) {
	stderr := []byte(strings.Repeat("warning: x\n", 10<<10) + "Error: execution error at (a:1:1): x\nError\n")
	for _, size := range []int{1, 3, 7, 4096, len(stderr)} {
		var said HelmSaid
		for rest := stderr; len(rest) > 0; {
			n := min(size, len(rest))
			if written, err := said.Write(rest[:n]); written != n || err != nil {
				t.Fatal(written, err)
			}
			rest = rest[n:]
		}
		if got := said.Reason(); got != helmOwnCheck || len(said.tail) > helmSaidKept {
			t.Errorf("pieces of %d: got %q, kept %d", size, got, len(said.tail))
		}
	}
}

// The words of two classes say no more than helm's message tells.
func TestHelmReasonWordsClaimNoMoreThanIsKnown(t *testing.T) {
	for stderr, want := range map[string]string{
		`Error: chart "loki" version "9.9.9" not found in https://c.example.com repository` + "\n":                     "the chart, or this version of it, is not in the chart repository",
		`Error: template: a/x.yaml:3:10: executing "a" at <.Values.a.b>: nil pointer evaluating interface {}.b` + "\n": "a template of the chart reads a field of something that is empty (an unset value or a cluster lookup)",
	} {
		if got := HelmReason([]byte(stderr)); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
