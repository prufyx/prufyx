// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// The limit is part of the program, so it stands in front of rules from a
// store as well: check, selected-rule check and scan.
func TestOrderLimitStandsInFrontOfStoreRules(t *testing.T) {
	t.Parallel()
	const rulePrefix = "etcd.experimental-flags-unsupported."
	raw, err := packagedRulePack()
	if err != nil {
		t.Fatal(err)
	}
	_, targets, err := BuildExternalTargetsFromPack(raw, "99")
	if err != nil {
		t.Fatal(err)
	}
	var store ExternalBundle
	for _, target := range targets {
		if target.Path == ProjectTargetPath("etcd") {
			if store, err = ParseExternalBundle(target.Bytes); err != nil {
				t.Fatal(err)
			}
		}
	}
	snapshot, err := NewStoreScanKnowledge(map[string]ExternalBundle{"etcd": store})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct{ from, rule, want string }{
		{"3.4.45", rulePrefix + "3-4-45-to-3-7-1", "UNKNOWN"},
		{"3.5.33", rulePrefix + "3-5-33-to-3-7-1", "UNKNOWN"},
		{"3.6.14", rulePrefix + "3-6-14-to-3-7-1", "PASS"},
	} {
		input := []byte(`{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED",` +
			`"current":{"components":[{"component":"pkg:github/etcd-io/etcd","version":"` + c.from + `","facts":[]}]},` +
			`"proposed":{"components":[{"component":"pkg:github/etcd-io/etcd","version":"3.7.1","facts":[{"id":"component.etcd.experimental_flags_present","state":"declared","boolValue":false}]}]}}`)
		check, err := store.Evaluate("etcd", input, now)
		if err != nil {
			t.Fatalf("check: %v", err)
		}
		selected, err := store.EvaluateRule("etcd", c.rule, input, now)
		if err != nil {
			t.Fatalf("selected rule: %v", err)
		}
		scan, err := snapshot.CheckFacts("etcd", []string{"component.etcd.experimental_flags_present"}, input, now)
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		for route, report := range map[string]Report{"check": check, "selected rule": selected, "scan": scan} {
			status, limited := "", false
			for _, claim := range report.Check.Claims {
				if claim.RuleID == c.rule {
					status, limited = claim.Status, constraintengine.OrderLimitWithheld(claim)
				}
			}
			if status != c.want || limited != (c.want == "UNKNOWN") {
				t.Errorf("%s from %s: claim %q limited %t", route, c.from, status, limited)
			}
		}
	}
}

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
