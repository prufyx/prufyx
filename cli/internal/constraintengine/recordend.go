// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"encoding/json"
	"fmt"
)

// A fact about named releases does not age: the releases and the cited commits
// stay what they are, so only an event (a withdrawal) changes the answer. Such
// a record may carry no validUntil. Every other record keeps its end. Which is
// which is decided by the record's kind alone, in the one closed table below;
// never by a project. A kind that is not in the table keeps its end.
//
// A record of a kind that may omit its end and still carries one is read as
// every dated record is: it ends at that date.

// RecordKind is the kind of a knowledge record, as far as its end date goes.
type RecordKind string

// The kinds.
const (
	// KindRuleExactPair is a rule about one exact pair of releases that meets
	// every clause of the fixed-version predicate (lease.go).
	KindRuleExactPair RecordKind = "rule.exact-pair"
	KindRuleRange     RecordKind = "rule.range"
	KindRuleCrossing  RecordKind = "rule.crossing"
	KindRuleWindow    RecordKind = "rule.window"
	KindRuleChart     RecordKind = "rule.chart"
	// KindRuleAbsence is a rule that says something is absent from a release,
	// which a moved tag can change.
	KindRuleAbsence   RecordKind = "rule.absence"
	KindRuleOther     RecordKind = "rule.other"
	KindServedAPIList RecordKind = "served-api-list"
	KindPathPolicy    RecordKind = "path-policy"
)

// LineKind is the kind of a line attestation of the fact family.
func LineKind(factFamily string) RecordKind { return RecordKind("line." + factFamily) }

// recordEndTable is the closed table: true when a record of the kind may carry
// no validUntil.
var recordEndTable = map[RecordKind]bool{
	KindRuleExactPair: true,
	KindRuleRange:     false,
	KindRuleCrossing:  false,
	KindRuleWindow:    false,
	KindRuleChart:     false,
	KindRuleAbsence:   false,
	KindRuleOther:     false,
	// Comparisons that name every release they read, with its commit.
	LineKind("crd.custom_resource_versions"):  true,
	LineKind("changelog.listed_entries"):      true,
	LineKind("changelog.attested_entries"):    false,
	LineKind("kubernetes.removed_served_gvk"): false,
	KindServedAPIList:                         false,
	KindPathPolicy:                            false,
}

// MayOmitEnd reports whether a record of the kind may carry no validUntil.
func MayOmitEnd(kind RecordKind) bool { return recordEndTable[kind] }

// FreshnessNoEnd is the evidence freshness of an active rule without an end.
const FreshnessNoEnd = "no_end"

// ruleKind is the kind of one rule.
func ruleKind(r rule) RecordKind {
	switch {
	case r.Window != nil || r.Operator == OperatorKubernetesWindow:
		return KindRuleWindow
	case r.Range != nil:
		return KindRuleRange
	case r.Crossing != nil:
		return KindRuleCrossing
	case r.Subject.Chart != nil:
		return KindRuleChart
	case r.Operator == "forbid_target_version" || r.Operator == "require_component_version":
		return KindRuleAbsence
	case len(pinnedClauseReasons(r, true)) != 0:
		return KindRuleOther
	}
	return KindRuleExactPair
}

// RuleWithoutEnd reports whether one rule's exact JSON carries no validUntil.
// It is an error when the member is missing from a rule that needs one, and
// when the rule cannot be read. A member that is present, even empty, is not a
// missing one: the caller reads it as a date and refuses what is none.
func RuleWithoutEnd(raw []byte) (bool, error) {
	var shape struct {
		Evidence map[string]json.RawMessage `json:"evidence"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		return false, ErrInvalid
	}
	if _, present := shape.Evidence["validUntil"]; present {
		return false, nil
	}
	var r rule
	if err := json.Unmarshal(raw, &r); err != nil {
		return false, ErrInvalid
	}
	if r.Evidence.ValidUntil != "" || r.Evidence.Lease != "" || !MayOmitEnd(ruleKind(r)) {
		return false, fmt.Errorf("validity time: %w", ErrInvalid)
	}
	return true, nil
}

// noEndClaim holds a claim without an end to what only such a rule produces.
func noEndClaim(claim Claim) bool {
	return (claim.EvidenceFreshness == FreshnessNoEnd || claim.EvidenceFreshness == "withdrawn" || claim.EvidenceFreshness == "clock_before_review") &&
		pinnedOperator(claim.Operator) && claim.Severity == "" && claim.SubjectMatch == nil && claim.CrossingMatch == nil &&
		EffectiveBasis(claim.EvidenceBasis) == BasisReviewed
}
