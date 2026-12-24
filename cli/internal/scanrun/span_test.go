// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// TestSpanOverMinorsIsNotOneStep: a Kubernetes span over several minor lines
// is never a pass. The first line names the steps in between.
func TestSpanOverMinorsIsNotOneStep(t *testing.T) {
	t.Parallel()
	// Into 1.32 one step is not decided, so the line does not say the steps
	// are judged and counts the area instead.
	for _, c := range []struct{ from, to, line string }{
		{"1.29.0", "1.31.0", "go through 1.30, 1.31; each step is judged below"},
		{"1.29.0", "1.32.0", "go through 1.30, 1.31, 1.32; 1 other area was not checked"},
		{"1.24.3", "1.26.1", "go through 1.25, 1.26; each step is judged below"},
	} {
		t.Run(c.from+"-"+c.to, func(t *testing.T) {
			result := mustScanAsIs(t, nil, kubernetesPair(breakingCase(t, "plain-deployment"), c.from, c.to)...)
			if result.Exit != scanreport.ExitUnknown {
				t.Fatalf("exit %d, want 11\n%s", result.Exit, gapText(result.Report, ""))
			}
			headline := result.Report.Headline
			if headline != "UNKNOWN: not one step, "+c.line {
				t.Errorf("headline %q", headline)
			}
		})
	}
	// One minor line and a patch upgrade are one step.
	for _, c := range []struct{ from, to string }{{"1.29.0", "1.30.0"}, {"1.30.0", "1.31.4"}} {
		result := mustScanAsIs(t, nil, kubernetesPair(breakingCase(t, "plain-deployment"), c.from, c.to)...)
		if result.Exit != scanreport.ExitPass || strings.Contains(result.Report.Headline, "not one step") {
			t.Errorf("%s -> %s: exit %d, %q", c.from, c.to, result.Exit, result.Report.Headline)
		}
	}
	// A step that breaks stays blocked.
	result := mustScanAsIs(t, nil, kubernetesPair(breakingCase(t, "k8s-pdb-in-list"), "1.23.0", "1.25.0")...)
	if result.Exit != scanreport.ExitBlocked {
		t.Errorf("breaking step: exit %d, want 10\n%s", result.Exit, gapText(result.Report, ""))
	}
}
