// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// A withheld PASS is a rule that matched the pair. If every end-to-end PASS is
// withheld, the pair must stay UNKNOWN: NO_RULE is neutral and would let the
// hops alone carry a chain to PASS.
func TestOrderLimitWithheldClaimIsNotNoRule(t *testing.T) {
	claim := constraintengine.Claim{RuleID: "a.b", Status: "UNKNOWN", ReasonCode: "RULE_TRANSITION_NOT_REVIEWED"}
	other := Report{Check: constraintengine.Report{Claims: []constraintengine.Claim{claim}}}
	if !noRule(other) {
		t.Fatal("control: a rule for another transition is no rule for this one")
	}
	claim.NextAction = "upgrade order limit: example"
	withheld := Report{Check: constraintengine.Report{Claims: []constraintengine.Claim{claim}}}
	if noRule(withheld) || decidedClaims(withheld) != 1 {
		t.Fatal("a withheld PASS reads as no rule")
	}
}
