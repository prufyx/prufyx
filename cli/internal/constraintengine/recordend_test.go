// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func noEnd(evidence map[string]any) { delete(evidence, "validUntil") }

// endDocument is leaseDocument with the whole rule open to mutate.
func endDocument(operator string, mutate func(rule, evidence map[string]any)) []byte {
	extra := ""
	switch operator {
	case "forbid_predicate_value":
		extra = pinnedCondition
	case "require_intermediate_version":
		extra = `"intermediate":"1.5.0"`
	case "require_component_version":
		extra = `"dependency":{"side":"proposed","component":"` + testComponent + `","comparison":"gte","version":"1.0.0"}`
	}
	document := testRuleDocument(operator, extra)
	rule := document["rules"].([]any)[0].(map[string]any)
	mutate(rule, rule["evidence"].(map[string]any))
	raw, _ := json.Marshal(document)
	return raw
}

func evaluateEnd(t *testing.T, operator string, mutate func(rule, evidence map[string]any), at string) (Report, []byte) {
	t.Helper()
	registry := testRegistry(t)
	rules, err := ParseRuleSet(endDocument(operator, mutate), registry)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	now, err := time.Parse(time.RFC3339, at)
	if err != nil {
		t.Fatal(err)
	}
	input := testInput(t, registry, `{"id":"`+testFact+`","state":"declared","boolValue":true}`, "2.0.0")
	report, err := Evaluate(input, rules, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalReport(report)
	if err != nil {
		t.Fatalf("the report does not seal: %v", err)
	}
	return report, raw
}

// A rule about one exact pair of releases may carry no end, and then decides
// on any day after its review.
func TestExactPairRuleWithoutEndDoesNotExpire(t *testing.T) {
	for _, operator := range []string{"forbid_predicate_value", "require_intermediate_version"} {
		for _, at := range []string{"2026-06-01T00:00:00Z", "2036-06-01T00:00:00Z"} {
			report, raw := evaluateEnd(t, operator, func(_, e map[string]any) { noEnd(e) }, at)
			claim := report.Claims[0]
			if claim.Status != "BLOCKED" || claim.EvidenceFreshness != "no_end" || claim.EvidenceValidUntil != "" {
				t.Fatalf("%s at %s: %+v", operator, at, claim)
			}
			if strings.Contains(string(raw), "evidenceValidUntil") {
				t.Fatalf("an empty end is written: %s", raw)
			}
		}
	}
}

func TestExactPairRuleWithoutEndKeepsClockAndWithdrawal(t *testing.T) {
	report, _ := evaluateEnd(t, "forbid_predicate_value", func(_, e map[string]any) { noEnd(e) }, "2025-06-01T00:00:00Z")
	if got := report.Claims[0]; got.Status != "UNKNOWN" || got.ReasonCode != "RULE_EVIDENCE_CLOCK_BEFORE_REVIEW" {
		t.Fatalf("before its review: %+v", got)
	}
	report, _ = evaluateEnd(t, "forbid_predicate_value", func(_, e map[string]any) { noEnd(e); e["state"] = "withdrawn" }, "2036-06-01T00:00:00Z")
	if got := report.Claims[0]; got.Status != "UNKNOWN" || got.ReasonCode != "RULE_EVIDENCE_WITHDRAWN" {
		t.Fatalf("withdrawn: %+v", got)
	}
}

// Every other shape keeps its end: a missing one, an empty one and a null one
// are refused.
func TestRuleThatKeepsAnEndIsRefusedWithoutOne(t *testing.T) {
	registry := testRegistry(t)
	type shape struct {
		name, operator string
		mutate         func(rule, evidence map[string]any)
	}
	for _, test := range []shape{
		{"empty end", "forbid_predicate_value", func(_, e map[string]any) { e["validUntil"] = "" }},
		{"null end", "forbid_predicate_value", func(_, e map[string]any) { e["validUntil"] = nil }},
		{"another spelling of the member", "forbid_predicate_value", func(_, e map[string]any) { noEnd(e); e["ValidUntil"] = "" }},
		{"time lease named", "forbid_predicate_value", func(_, e map[string]any) { noEnd(e); e["lease"] = "time" }},
		{"pinned lease", "forbid_predicate_value", func(_, e map[string]any) { noEnd(e); e["lease"] = "pinned" }},
		{"mechanical basis", "forbid_predicate_value", func(_, e map[string]any) { noEnd(e); mechanical(e) }},
		{"consensus basis", "forbid_predicate_value", func(_, e map[string]any) { noEnd(e); e["basis"] = "consensus" }},
		{"absent in the target", "forbid_target_version", func(_, e map[string]any) { noEnd(e) }},
		{"absent dependency", "require_component_version", func(_, e map[string]any) { noEnd(e) }},
		{"severity", "require_component_version", func(r, e map[string]any) { noEnd(e); r["severity"] = "unsupported" }},
		{"source on a branch", "forbid_predicate_value", func(_, e map[string]any) {
			noEnd(e)
			e["sources"].([]any)[0].(map[string]any)["url"] = "https://github.com/example/controller/blob/main/docs/upgrade.md"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ParseRuleSet(endDocument(test.operator, test.mutate), registry); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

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

// This change moves no verdict for a rule that carries an end.
func TestDatedRuleIsUnchanged(t *testing.T) {
	keep := func(_, _ map[string]any) {}
	before, _ := evaluateEnd(t, "forbid_predicate_value", keep, "2026-12-31T23:59:59Z")
	if got := before.Claims[0]; got.Status != "BLOCKED" || got.EvidenceFreshness != "current" || got.EvidenceValidUntil != "2027-01-01T00:00:00Z" {
		t.Fatalf("inside its window: %+v", got)
	}
	after, _ := evaluateEnd(t, "forbid_predicate_value", keep, "2027-01-01T00:00:00Z")
	if got := after.Claims[0]; got.Status != "UNKNOWN" || got.ReasonCode != "RULE_EVIDENCE_STALE" || got.EvidenceFreshness != "stale" {
		t.Fatalf("at its end: %+v", got)
	}
}

// A report may not carry an empty end or the no_end freshness by any other way.
func TestValidClaimsNoEnd(t *testing.T) {
	report, _ := evaluateEnd(t, "forbid_predicate_value", func(_, e map[string]any) { noEnd(e) }, "2026-06-01T00:00:00Z")
	claim := report.Claims[0]
	if !validClaims([]Claim{claim}) || !coverableClaim(claim) {
		t.Fatalf("a no-end claim is refused: %+v", claim)
	}
	for name, mutate := range map[string]func(*Claim){
		"current without an end": func(c *Claim) { c.EvidenceFreshness = "current" },
		"stale without an end":   func(c *Claim) { c.EvidenceFreshness = "stale" },
		"pinned without an end":  func(c *Claim) { c.EvidenceFreshness = FreshnessPinned },
		"no_end with a date":     func(c *Claim) { c.EvidenceValidUntil = "2036-01-01T00:00:00Z" },
		"absence operator":       func(c *Claim) { c.Operator = "forbid_target_version" },
		"range match":            func(c *Claim) { c.SubjectMatch = &SubjectMatch{} },
		"crossing match":         func(c *Claim) { c.CrossingMatch = &CrossingMatch{} },
		"severity":               func(c *Claim) { c.Severity = SeverityUnsupported },
		"mechanical":             func(c *Claim) { c.EvidenceBasis = BasisMechanical },
	} {
		forged := claim
		mutate(&forged)
		if validClaims([]Claim{forged}) {
			t.Errorf("%s: accepted", name)
		}
	}
}
