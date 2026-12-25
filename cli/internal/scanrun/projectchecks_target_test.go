// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// Without a current version, the line "a check exists for this target and was
// not run" is said only for a target that a reviewed rule covers. A target no
// rule covers keeps the gap for missing knowledge, and neither one passes.
func TestScanNamesAnUnrunProjectCheckOnlyForACoveredTarget(t *testing.T) {
	t.Parallel()
	const said = "check exists for upgrades to "
	for _, c := range []struct {
		to   string
		want bool
	}{
		{"11.0.0", true},
		{"11.0.1", false},
		{"10.4.0", false},
		{"11.0.0-rc.1", false},
	} {
		result := projectScan(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI)}, "--to", "grafana="+c.to)
		text := projectGapText(result.Report)
		if result.Exit != scanreport.ExitUnknown || len(result.Report.Findings) != 0 {
			t.Errorf("%s: exit %d findings %v", c.to, result.Exit, findingIDs(result.Report))
		}
		if got := strings.Contains(text, said+c.to); got != c.want {
			t.Errorf("%s: unrun check named %v, want %v:\n%s", c.to, got, c.want, text)
		}
		if !strings.Contains(text, "grafana ") {
			t.Errorf("%s: no grafana gap:\n%s", c.to, text)
		}
	}
}
