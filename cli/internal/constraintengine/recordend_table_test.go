// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import "testing"

// A range, a crossing and a window rule keep their end.
func TestRangeCrossingAndWindowKindsKeepTheirEnd(t *testing.T) {
	base := rule{Operator: "forbid_predicate_value", Subject: transition{Component: testComponent, From: "1.0.0", To: "2.0.0"},
		Evidence: evidence{State: "active", Sources: []SourceEvidence{{ID: "s", URL: "https://github.com/example/controller/blob/" + testRevision + "/a.md", Revision: testRevision, ContentDigest: testDigest, StartLine: 1, EndLine: 2}}}}
	if !MayOmitEnd(ruleKind(base)) {
		t.Fatalf("the base rule is an exact pair: %s", ruleKind(base))
	}
	for name, mutate := range map[string]func(*rule){
		"range":    func(r *rule) { r.Range = &VersionRange{} },
		"crossing": func(r *rule) { r.Crossing = &CrossingSpec{} },
		"window":   func(r *rule) { r.Window = &kubernetesWindow{} },
		"chart":    func(r *rule) { r.Subject.Chart = &ChartRef{} },
		"notice":   func(r *rule) { r.Operator = OperatorNoticeOneWay },
		"set":      func(r *rule) { r.Operator = OperatorForbidSetMember },
		"new":      func(r *rule) { r.Operator = "something_new" },
	} {
		r := base
		mutate(&r)
		if MayOmitEnd(ruleKind(r)) {
			t.Errorf("%s: kind %s may omit its end", name, ruleKind(r))
		}
	}
}

// The table is closed: exactly these kinds, and only these may omit an end.
func TestRecordEndTableIsClosed(t *testing.T) {
	want := map[RecordKind]bool{
		KindRuleExactPair: true, KindRuleRange: false, KindRuleCrossing: false, KindRuleWindow: false,
		KindRuleChart: false, KindRuleAbsence: false, KindRuleOther: false,
		LineKind("crd.custom_resource_versions"): true, LineKind("changelog.listed_entries"): true,
		LineKind("changelog.attested_entries"): false, LineKind("kubernetes.removed_served_gvk"): false,
		KindServedAPIList: false, KindPathPolicy: false,
	}
	if len(recordEndTable) != len(want) {
		t.Fatalf("the table holds %d kinds, want %d", len(recordEndTable), len(want))
	}
	for kind, may := range want {
		if _, known := recordEndTable[kind]; !known || MayOmitEnd(kind) != may {
			t.Errorf("%s: known %v, may omit %v, want %v", kind, known, MayOmitEnd(kind), may)
		}
	}
	if MayOmitEnd("") || MayOmitEnd("rule.unknown") || MayOmitEnd(LineKind("crd.unknown")) {
		t.Fatal("an unknown kind may omit its end")
	}
}
