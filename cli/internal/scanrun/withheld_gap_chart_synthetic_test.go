// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package scanrun

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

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
