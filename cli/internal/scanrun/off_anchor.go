// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// offAnchorSiblings are the verdict rules of component that do not match
// from -> to although their anchor lies inside the range of a verdict rule
// that matches it through that range (constraintengine RangeHoldsUnmatched).
// The check routes report each as unreviewed for the pair; scan does the same,
// so such a rule never leaves a hop covered. No notice or lead rule takes part,
// and neither does a chart rule: from and to are application versions.
func offAnchorSiblings(rules []cncfcheck.ScanRule, component, from, to string, skipSet bool) []cncfcheck.ScanRule {
	// skipSet leaves out the rules with a set condition. The application scan
	// supplies no set fact (its facts are the removal booleans and the kubelet
	// skew), so it never decides such a rule; off its anchor the rule takes no
	// part here, as before this change. A set rule that overlaps the hop is
	// still judged with the hop's rules (and leaves a gap there). The
	// custom-resource scan decides its set rules and passes false.
	verdict := func(rule cncfcheck.ScanRule) bool {
		return rule.Scope.Component == component && rule.Scope.Transition.Chart == nil && !rule.Notice && !rule.SetNotice && !(skipSet && rule.SetFact != "") && rule.Basis != constraintengine.BasisLead
	}
	var siblings []cncfcheck.ScanRule
	for _, sibling := range rules {
		if !verdict(sibling) {
			continue
		}
		for _, ranged := range rules {
			if verdict(ranged) && ranged.Scope.Transition.RangeHoldsUnmatched(sibling.Scope.Transition, from, to) {
				siblings = append(siblings, sibling)
				break
			}
		}
	}
	return siblings
}

// offAnchorReason is the engine's reason of such a rule's claim.
const offAnchorReason = "RULE_TRANSITION_NOT_REVIEWED"
