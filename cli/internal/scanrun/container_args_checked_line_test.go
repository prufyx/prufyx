// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The component of a container args rule is never covered. A blocker of such a
// rule is still something evaluated, and a scan without one is not.
func TestScanContainerArgsBlockerIsNotCalledNothingEvaluated(t *testing.T) {
	t.Parallel()
	querier := func(args ...string) argsObject {
		return argsWorkload("Deployment", "querier", argsContainer("querier", argsCortexImage, args...))
	}
	surfaces := func(report scanreport.Report) []string {
		return []string{
			string(scanreport.Human(report, scanreport.HumanOptions{})),
			string(scanreport.Markdown(report, scanreport.MarkdownOptions{})),
		}
	}

	blocked := argsCortex(t, querier(argsCortexFlag))
	wantBlocked(t, blocked, argsCortexRule)
	for _, text := range surfaces(blocked.Report) {
		if strings.Contains(text, "nothing evaluated") || !strings.Contains(text, "partially evaluated: the checks that found a problem in cortex") {
			t.Errorf("a blocked report says that nothing was evaluated:\n%s", text)
		}
	}

	clean := argsCortex(t, querier("-target=querier"))
	if len(clean.Report.Findings) != 0 {
		t.Fatalf("findings %+v", clean.Report.Findings)
	}
	for _, text := range surfaces(clean.Report) {
		if strings.Contains(text, "the checks that found a problem") {
			t.Errorf("a report without a finding names checks that found a problem:\n%s", text)
		}
	}
}
