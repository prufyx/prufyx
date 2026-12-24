// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// crdIntermediateRule is a test-only rule without facts, of the shape of a
// reviewed intermediate: Strimzi 0.51.0 to 1.0.0 must go through 0.52. It is
// not a rule over the custom-resource set and is never published.
var crdIntermediateRule = `{"id":"` + crdIntermediateID + `","operator":"require_intermediate_version","subject":{"component":"` + crdComponent + `","from":"0.51.0","to":"1.0.0"},"intermediate":"0.52.0",` +
	`"evidence":{"state":"active","reviewedAt":"` + currentReviewed + `","validUntil":"` + currentUntil + `","sources":[{"id":"crd-1-0-0","url":"https://github.com/strimzi/strimzi-kafka-operator/blob/` + crdRevision + `/install/cluster-operator/040-Crd-kafka.yaml","revision":"` + crdRevision + `","contentDigest":"sha256:` + "0000000000000000000000000000000000000000000000000000000000000000" + `","startLine":1,"endLine":2}]},` +
	`"reasonCode":"REVIEWED_SOURCE_CONSTRAINT","nextAction":"upgrade through Strimzi 0.52.x first"}`

const crdIntermediateID = "strimzi.test-intermediate.0-51-0-to-1-0-0"

// crdIntermediateWithinMinorRule requires 0.52 on the way from 0.51.0 to
// 0.53.0: a route the scan plans through 0.52.
var crdIntermediateWithinMinorRule = strings.NewReplacer(crdIntermediateID, "strimzi.test-intermediate.0-51-0-to-0-53-0", `"from":"0.51.0","to":"1.0.0"`, `"from":"0.51.0","to":"0.53.0"`).Replace(crdIntermediateRule)

// TestScanIntermediateOutsideTheSetIsNamedWhenTheRouteSkipsIt: beside the
// rules over the set, the engine returns the claims of the project's rules
// that read no fact of the set. A rule that requires an intermediate version
// is not one scan judges for a custom-resource project, but a blocker is
// never dropped: when the planned route does not stop on the line the rule
// names (here one direct hop), the scan names the rule in a gap and answers
// UNKNOWN, where it used to stop with an integrity failure.
func TestScanIntermediateOutsideTheSetIsNamedWhenTheRouteSkipsIt(t *testing.T) {
	t.Parallel()
	knowledge := newCRDKnowledge(t, crdIntermediateRule)
	result := crdScan(t, knowledge, []string{settingsDoc}, "--from", "strimzi=0.51.0", "--to", "strimzi=1.0.0")
	report := result.Report
	if result.Exit != scanreport.ExitUnknown || report.Verdict != scanreport.VerdictUnknown {
		t.Fatalf("exit %d verdict %s; want an undecided scan", result.Exit, report.Verdict)
	}
	if len(report.Paths) != 1 || len(report.Paths[0].Hops) != 1 {
		t.Fatalf("the route from 0.51.0 to 1.0.0 is one direct hop here: %+v", report.Paths)
	}
	if !hasComponentGap(report, "strimzi", scanreport.ReasonComponentNotCovered, crdIntermediateID) {
		t.Fatalf("no gap names the rule the route does not satisfy: %v", gapReasons(report))
	}
	for _, gap := range report.Gaps {
		if gap.Reason == scanreport.ReasonComponentNotCovered && strings.Contains(gap.Detail, crdIntermediateID) {
			if !strings.Contains(gap.Detail, "0.52") || !strings.Contains(gap.Action, "plan the upgrade through 0.52.x first, or check by hand what that rule describes for strimzi") {
				t.Fatalf("the gap does not say what is missing and what to do: %+v", gap)
			}
		}
	}
	for _, finding := range report.Findings {
		if finding.RuleID == crdIntermediateID {
			t.Fatalf("scan does not judge the rule, so it is not a finding: %+v", finding)
		}
	}
}

// TestScanIntermediateOutsideTheSetIsQuietWhenTheRouteStopsOnTheLine: a route
// that stops on the line the intermediate rule names satisfies the rule. The
// scan reports nothing about it and does not stop with an integrity failure.
func TestScanIntermediateOutsideTheSetIsQuietWhenTheRouteStopsOnTheLine(t *testing.T) {
	t.Parallel()
	knowledge := newCRDKnowledge(t, crdIntermediateWithinMinorRule)
	result := crdScan(t, knowledge, []string{settingsDoc}, "--from", "strimzi=0.51.0", "--to", "strimzi=0.53.0")
	report := result.Report
	if result.Exit != scanreport.ExitUnknown || report.Verdict != scanreport.VerdictUnknown {
		t.Fatalf("exit %d verdict %s; want an undecided scan", result.Exit, report.Verdict)
	}
	if len(report.Paths) != 1 || len(report.Paths[0].Hops) != 2 {
		t.Fatalf("the route from 0.51.0 to 0.53.0 stops on 0.52 here: %+v", report.Paths)
	}
	if hasComponentGap(report, "strimzi", scanreport.ReasonComponentNotCovered, crdIntermediateID) || hasComponentGap(report, "strimzi", scanreport.ReasonComponentNotCovered, "strimzi.test-intermediate.0-51-0-to-0-53-0") {
		t.Fatalf("the route satisfies the rule, so no gap names it: %v", gapReasons(report))
	}
	for _, finding := range report.Findings {
		if strings.Contains(finding.RuleID, "test-intermediate") {
			t.Fatalf("the route satisfies the rule, so it is not a finding: %+v", finding)
		}
	}
}
