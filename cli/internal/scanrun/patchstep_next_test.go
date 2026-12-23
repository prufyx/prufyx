// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"
)

// The next action of a custom resource offers to split the upgrade into minor
// upgrades only when the pair is not inside one release line.
func TestScanCustomResourceNextActionInsideOneLine(t *testing.T) {
	t.Parallel()
	const split = "; scan each minor upgrade separately or verify by hand"
	for name, tc := range map[string]struct {
		rule       string // a rule that applies to the hop and is not evaluated
		id         string
		from, to   string
		start, end string
	}{
		"inside one line": {"", "", "0.51.0", "0.51.1",
			"no reviewed rule or line review decides strimzi 0.51.0 -> 0.51.1", "; verify by hand"},
		"inside one line with an undecided rule": {patchRule, "strimzi.synthetic-patch", "0.51.0", "0.51.1",
			"no reviewed rule or line review decides hop ", " of strimzi 0.51.0 -> 0.51.1; verify by hand"},
		"across lines": {"", "", "0.52.0", "0.53.0",
			"no reviewed rule or line review decides strimzi 0.52.0 -> 0.53.0", split},
		"across lines with an undecided rule": {crdLineRule, crdLineRuleID, "0.50.0", "0.51.0",
			"no reviewed rule or line review decides hop ", " of strimzi 0.50.0 -> 0.51.0" + split},
	} {
		t.Run(name, func(t *testing.T) {
			k := newAttestedCRD(t, nil)
			if tc.rule != "" {
				k = newAttestedCRD(t, nil, tc.rule)
				k.crdKnowledge.unevaluated = map[string]bool{tc.id: true}
			}
			result := crdScan(t, k, []string{kafkaV1Doc}, "--from", "strimzi="+tc.from, "--to", "strimzi="+tc.to, "--resource-scope-complete")
			if len(result.Report.CustomResources) != 1 {
				t.Fatalf("custom resources %+v", result.Report.CustomResources)
			}
			next := result.Report.CustomResources[0].Next
			if !strings.HasPrefix(next, tc.start) || !strings.HasSuffix(next, tc.end) || strings.Contains(next, "minor upgrade") != strings.HasSuffix(tc.end, split) {
				t.Fatalf("next %q", next)
			}
		})
	}
}
