// SPDX-License-Identifier: AGPL-3.0-only

package batchcheck

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

func windowTestClaim(status, reason string) constraintengine.Claim {
	return constraintengine.Claim{
		RuleID: "widget-3-5", Status: status, ReasonCode: reason, Operator: constraintengine.OperatorKubernetesWindow,
		NextAction: "see the upstream-stated Kubernetes window for this project line",
		KubernetesWindow: &constraintengine.KubernetesWindowMatch{
			Role: constraintengine.WindowRoleAnswer, StatementKind: constraintengine.WindowKindSupported, Line: "3.5", PatchFrom: "3.5.0",
			KMin: "1.27", KMax: "1.30", ProposedProject: "3.5.0", ProposedKubernetes: "1.30.0",
		},
	}
}

// A window claim adds its labelled lines to the notes of an item and never
// turns the outcome into a pass: batch then exits UNKNOWN, not 0.
func TestWindowClaimNeverMakesABatchItemPass(t *testing.T) {
	for _, c := range []constraintengine.Claim{
		windowTestClaim(constraintengine.StatusWithinStatedWindow, constraintengine.ReasonKWithinWindow),
		windowTestClaim(constraintengine.StatusUnsupported, constraintengine.ReasonKBelowMin),
		windowTestClaim("UNKNOWN", constraintengine.ReasonKAboveMax),
	} {
		notes := claimNotes([]constraintengine.Claim{c})
		if len(notes) == 0 {
			t.Fatalf("%s: a window claim must add its lines", c.Status)
		}
		labelled := false
		for _, line := range notes {
			labelled = labelled || strings.Contains(line, constraintengine.KubernetesWindowLabel)
		}
		if !labelled {
			t.Fatalf("%s: no window line carries the label: %v", c.Status, notes)
		}
		for name, views := range map[string][]claimView{"community": communityClaimViews([]constraintengine.Claim{c}), "cncf": cncfClaimViews([]constraintengine.Claim{c})} {
			result := fromClaims(ItemResult{}, views)
			if result.Outcome == "PASS" || result.Category == "PASS" {
				t.Fatalf("%s/%s: a window claim made the item pass: %+v", name, c.Status, result)
			}
			if _, exit := aggregate([]ItemResult{result}); exit == 0 {
				t.Fatalf("%s/%s: a window claim made the batch exit 0", name, c.Status)
			}
		}
	}
	// Pass control: a plain PASS claim still passes, so the assertions above are not vacuous.
	pass := constraintengine.Claim{RuleID: "p", Status: "PASS", ReasonCode: "R"}
	if result := fromClaims(ItemResult{}, communityClaimViews([]constraintengine.Claim{pass})); result.Category != "PASS" {
		t.Fatalf("control: %+v", result)
	}
}

func TestWindowClaimNotSelectedAddsNoNote(t *testing.T) {
	c := windowTestClaim("UNKNOWN", constraintengine.ReasonKRowNotSelected)
	c.KubernetesWindow.Role = constraintengine.WindowRoleNotSelected
	if notes := claimNotes([]constraintengine.Claim{c}); len(notes) != 0 {
		t.Fatalf("a row that is not selected must add no note: %v", notes)
	}
}
