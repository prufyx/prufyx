// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A withheld pass is not a rule that "could not be decided": the open matter is
// named once per step, with the sentence of the claim.
func assertNamedOnce(t *testing.T, report scanreport.Report, sentence string) {
	t.Helper()
	named := 0
	for _, gap := range report.Gaps {
		if strings.Contains(gap.Detail, "RULE_TRANSITION_NOT_REVIEWED") {
			t.Errorf("withheld pass printed as undecided: %q", gap.Detail)
		}
		if strings.Contains(gap.Detail, sentence) {
			named++
		}
	}
	if named != 1 {
		t.Errorf("open matter named %d times: %+v", named, report.Gaps)
	}
}

func TestScanWithheldRulePassIsNamedOnce(t *testing.T) {
	t.Parallel()
	result, _ := passLimitScan(t, kafkaDoc("v1"), "strimzi", "0.51.0", "1.0.0")
	if result.Exit != 11 {
		t.Fatalf("exit %d", result.Exit)
	}
	assertNamedOnce(t, result.Report, "status.storedVersions is not checked")
}

// The same on a chart hop, where the sentence is an upgrade order limit.
func TestChartWithheldRulePassIsNamedOnce(t *testing.T) {
	const sentence = "upgrade order limit: synthetic sentence"
	knowledge := claimEditor{Knowledge: installCharts(t, baseChartEntries("")), edit: func(claims []constraintengine.Claim) {
		for i := range claims {
			if claims[i].RuleID == chartRequireID || claims[i].RuleID == chartForbidID {
				claims[i].Status, claims[i].ReasonCode, claims[i].NextAction = "UNKNOWN", "RULE_TRANSITION_NOT_REVIEWED", sentence
				claims[i].SubjectMatch, claims[i].CrossingMatch = nil, nil
			}
		}
	}}
	result := chartScan(t, knowledge, []string{"auth:\n  token: x\n"}, "--helm-values-complete")
	if result.Exit != 11 {
		t.Fatalf("exit %d", result.Exit)
	}
	assertNamedOnce(t, result.Report, sentence)
}

// The action of an open matter does not send the reader to a source for an
// instruction the source does not give.
func TestScanOpenMatterActionPointsAtTheLineAbove(t *testing.T) {
	t.Parallel()
	result, report := passLimitScan(t, settingsDoc, "volcano", "1.13.5", "1.14.6")
	human := string(scanreport.Human(result.Report, scanreport.HumanOptions{}))
	const want = "do what the line above says before upgrading, or check this step by hand against the cited source"
	if !strings.Contains(report, want) || strings.Contains(report+human, "do what the cited source asks") {
		t.Fatalf("action: %s", report)
	}
}
