// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Evaluate is a pure reducer over opaque parser-issued capabilities and an
// explicit UTC clock. It neither reads system time nor emits SAFE.
//
// The aggregate stays UNKNOWN unless the caller declared a complete component
// scope and the rule document attested that it holds every reviewed rule for
// those components. With both present, the report enumerates per component
// what was evaluated and what was not, and may report SCOPE_COMPLETE_PASS or
// BLOCKED over the declared scope only.
//
// Evaluate reads the rules and the upgrade order limits only; it is what an
// extractor proves its own rules with. A verdict shown to a user comes from
// EvaluateUpgrade.
func Evaluate(input Input, rules RuleSet, now time.Time) (Report, error) {
	return evaluate(input, rules, now, false)
}

// EvaluateUpgrade is Evaluate for an answer about a user's upgrade: it also
// withholds the PASS of a step with an open matter (pass_limits.go).
func EvaluateUpgrade(input Input, rules RuleSet, now time.Time) (Report, error) {
	return evaluate(input, rules, now, true)
}

func evaluate(input Input, rules RuleSet, now time.Time, openMatters bool) (Report, error) {
	if !input.Valid() || !rules.Valid() || input.registryDigest == "" || input.registryDigest != rules.registryDigest || now.IsZero() || now.Location() != time.UTC || now.Nanosecond() != 0 {
		return Report{}, fmt.Errorf("evaluation capability or clock: %w", ErrIntegrity)
	}
	// A chart hop is evaluated only under the chart contract, which knows
	// that its versions are chart versions (chart.go).
	if input.document.declaresChart() && !rules.chart && !rules.chartNotice {
		return Report{}, fmt.Errorf("an input declaring a chart needs a rule document under the chart contract: %w", ErrInvalid)
	}
	var claims []Claim
	if rules.kubernetesWindow {
		// A window document is decided only under its own contract.
		claims = evaluateKubernetesWindowRules(input.document, rules.document.Rules, now)
	} else {
		claims = make([]Claim, len(rules.document.Rules))
		for index, rule := range rules.document.Rules {
			claims[index] = evaluateRule(input.document, rule, now)
		}
	}
	// Before boundary cover and scope: neither may rest on a withheld PASS.
	for index := range claims {
		for _, candidate := range rules.document.Rules {
			if candidate.ID == claims[index].RuleID {
				claims[index] = withholdPass(input.document, packagedOrderLimits, candidate.Subject.Component, claims[index])
				if openMatters {
					claims[index] = withholdUnconfirmed(input.document, candidate.Subject.Component, claims[index])
				}
			}
		}
	}
	if rules.boundaryCovered {
		coverBoundaryClaims(input.document, rules.document.Rules, claims)
	}
	inputDigest, _ := input.Digest()
	ruleDigest, _ := rules.Digest()
	scope, assessment := buildScopeCompleteness(input.document, rules.document, claims, rules.engineDigest())
	report := Report{
		Schema: ReportSchema, Assessment: assessment, InputAuthority: InputAuthority, RulesAuthority: RulesAuthority,
		EvaluatedAt: now.UTC().Format(time.RFC3339), InputDigest: inputDigest,
		RuleSetDigest: ruleDigest, PolicyID: rules.document.PolicyID,
		PolicyDigest: rules.document.PolicyDigest, EngineContractDigest: rules.engineDigest(), RegistryDigest: input.registryDigest,
		Claims:            claims,
		Omissions:         requiredOmissions(assessment),
		ScopeCompleteness: scope,
	}
	for _, side := range []inputSide{input.document.Current, input.document.Proposed} {
		for _, component := range side.Components {
			report.preRelease = report.preRelease || PreRelease(component.Version)
		}
	}
	return issueReport(report), nil
}

// evaluateRule decides one rule, then applies its basis: the basis may only
// withhold a verdict (consensus never passes, lead never blocks or passes),
// never create one.
func evaluateRule(input inputDocument, rule rule, now time.Time) Claim {
	return applyBasisSemantics(rule, evaluateRuleVerdict(input, rule, now))
}

// freshClaim opens the claim of a rule and applies the evidence checks every
// rule shares. usable is false when the claim already holds its final UNKNOWN:
// withdrawn, not yet reviewed or stale evidence.
func freshClaim(rule rule, now time.Time) (Claim, bool) {
	claim := Claim{RuleID: rule.ID, RuleDigest: digestJSON(rule), Operator: rule.Operator, ReasonCode: rule.ReasonCode, NextAction: rule.NextAction, EvidenceReviewedAt: rule.Evidence.ReviewedAt, EvidenceValidUntil: rule.Evidence.ValidUntil, RequiredFacts: requiredFacts(rule), Sources: append([]SourceEvidence(nil), rule.Evidence.Sources...), EvidenceBasis: rule.Evidence.Basis, EvidenceDerivedAt: rule.Evidence.DerivedAt, Severity: rule.Severity}
	if rule.Evidence.Extractor != nil {
		extractor := *rule.Evidence.Extractor
		claim.EvidenceExtractor = &extractor
	}
	if rule.Evidence.State == "withdrawn" {
		claim.Status, claim.ReasonCode, claim.EvidenceFreshness = "UNKNOWN", "RULE_EVIDENCE_WITHDRAWN", "withdrawn"
		claim.NextAction = withdrawnAction
		return claim, false
	}
	reviewed, _ := parseUTC(rule.Evidence.ReviewedAt)
	validUntil, _ := parseUTC(rule.Evidence.ValidUntil)
	if now.Before(reviewed) {
		claim.Status, claim.ReasonCode, claim.EvidenceFreshness = "UNKNOWN", "RULE_EVIDENCE_CLOCK_BEFORE_REVIEW", "clock_before_review"
		claim.NextAction = "correct the explicit UTC evaluation time and reassess"
		return claim, false
	}
	if rule.Evidence.Lease == LeasePinned {
		// A pinned lease does not end on time (it was validated against the
		// fixed-version predicate when the rule set was parsed).
		claim.EvidenceFreshness = FreshnessPinned
	} else if !now.Before(validUntil) {
		claim.Status, claim.ReasonCode, claim.EvidenceFreshness = "UNKNOWN", "RULE_EVIDENCE_STALE", "stale"
		claim.NextAction = staleAction(rule.Evidence.ValidUntil)
		return claim, false
	} else {
		claim.EvidenceFreshness = "current"
	}
	return claim, true
}

func evaluateRuleVerdict(input inputDocument, rule rule, now time.Time) Claim {
	claim, usable := freshClaim(rule, now)
	if !usable {
		return claim
	}
	if rule.Operator == OperatorKubernetesWindow {
		// A window rule exists only in a window document (ParseRuleSet) and is
		// decided only by evaluateKubernetesWindowRules; here it fails closed.
		claim.Status, claim.ReasonCode = "UNKNOWN", "RULE_OPERATOR_UNSUPPORTED"
		return claim
	}
	mode, reason := subjectAvailability(input, rule.transition())
	if reason != "" {
		claim.Status, claim.ReasonCode = "UNKNOWN", reason
		claim.NextAction = subjectAction(rule.Subject)
		if rule.Range != nil {
			claim.NextAction = rangeSubjectAction(rule.transition())
		}
		if reason == ReasonSubjectChartNotDeclared || reason == ReasonAppVersionNotDeclared {
			claim.NextAction = chartSubjectAction(rule.Subject)
		}
		return claim
	}
	if mode == MatchCrossing {
		// A crossing match may block and never passes (crossing.go).
		return applyCrossing(evaluateMatchedRule(input, rule, claim), rule)
	}
	if mode == MatchRange {
		// Every verdict reached through a range discloses it, whatever the
		// status, so a range claim can never be read as an anchor review.
		claim = evaluateMatchedRule(input, rule, claim)
		discloseRangeMatch(&claim, rule)
		return claim
	}
	return evaluateMatchedRule(input, rule, claim)
}

// evaluateMatchedRule decides a rule whose evidence is current and whose
// subject matched the declared transition.
func evaluateMatchedRule(input inputDocument, rule rule, claim Claim) Claim {
	for _, applicability := range rule.AppliesWhen {
		fact, found := findFact(input, applicability.Side, applicability.Component, applicability.FactID)
		if !found || fact.State != "declared" {
			claim.Status, claim.ReasonCode = "UNKNOWN", "RULE_APPLICABILITY_FACT_UNAVAILABLE"
			claim.NextAction = factAction(applicability, false)
			return claim
		}
		if !matchesCondition(fact, applicability) {
			claim.Status, claim.ReasonCode = "UNKNOWN", "RULE_APPLICABILITY_NOT_MATCHED"
			claim.NextAction = notApplicableAction(applicability)
			return claim
		}
	}

	switch rule.Operator {
	case OperatorForbidSetMember:
		return evaluateSetRule(input, rule, claim)
	case OperatorRequireSetMember:
		return evaluateRequireSetRule(input, rule, claim)
	case OperatorNoticeSetMemberPresent, OperatorNoticeSetMemberAbsent:
		// Informational only (notice_set.go): scope completeness never
		// counts it.
		return evaluateNoticeSetRule(input, rule, claim)
	case "forbid_predicate_value":
		fact, found := findFact(input, rule.Condition.Side, rule.Condition.Component, rule.Condition.FactID)
		if !found || fact.State != "declared" {
			claim.Status, claim.ReasonCode = "UNKNOWN", "RULE_FACT_UNAVAILABLE"
			claim.NextAction = factAction(*rule.Condition, false)
			return claim
		}
		if matchesCondition(fact, *rule.Condition) {
			claim.Status = "BLOCKED"
			return claim
		}
		claim.Status = "PASS"
	case "require_component_version":
		component, found := findComponent(input, rule.Dependency.Side, rule.Dependency.Component)
		if !found {
			claim.Status, claim.ReasonCode = "UNKNOWN", "RULE_DEPENDENCY_COMPONENT_MISSING"
			claim.NextAction = dependencyAction(*rule.Dependency)
			return claim
		}
		// A chart hop declares a chart version, never the application
		// version a dependency bound is about (chart.go).
		if component.Chart != nil {
			claim.Status, claim.ReasonCode = "UNKNOWN", ReasonAppVersionNotDeclared
			claim.NextAction = chartSubjectAction(transition{})
			return claim
		}
		comparison, comparable := compareVersions(LineFloor(component.Version), rule.Dependency.Version)
		if !comparable {
			// A version the engine cannot compare proves neither side of
			// the bound: never BLOCKED (nor UNSUPPORTED), never PASS.
			claim.Status, claim.ReasonCode = "UNKNOWN", ReasonDependencyVersionNotComparable
			claim.NextAction = dependencyVersionAction(*rule.Dependency)
			return claim
		}
		matches := rule.Dependency.Comparison == "eq" && comparison == 0 || rule.Dependency.Comparison == "gte" && comparison >= 0 || rule.Dependency.Comparison == "lte" && comparison <= 0 || rule.Dependency.Comparison == "lt" && comparison < 0
		if !matches {
			// BLOCKED, or UNSUPPORTED for a support-range rule
			// (severity.go).
			return applySeverity(rule, claim)
		}
		// A passing inequality establishes only this cited numeric bound; it
		// does not generalize support to every version satisfying that bound.
		claim.Status = "PASS"
	case "require_intermediate_version":
		// Input describes only current and final proposed identities. A reviewed
		// mandatory intermediate therefore blocks this direct transition; a later
		// planner may issue separate transitions for each hop.
		claim.Status = "BLOCKED"
	case "forbid_target_version":
		claim.Status = "BLOCKED"
	case OperatorNoticeOneWay:
		// Informational only: the reviewed transition cannot be rolled
		// back. Scope completeness never counts it (see notice.go).
		claim.Status = StatusNotice
	default:
		claim.Status, claim.ReasonCode = "UNKNOWN", "RULE_OPERATOR_UNSUPPORTED"
	}
	return claim
}

// subjectAvailability is the engine's single subject gate. Claims and scope
// applicability both call it, and it decides membership only through the
// shared matcher.
func subjectAvailability(input inputDocument, subject RuleTransition) (MatchMode, string) {
	current, currentFound := findComponent(input, "current", subject.Component)
	proposed, proposedFound := findComponent(input, "proposed", subject.Component)
	if !currentFound || !proposedFound {
		return MatchNone, "RULE_SUBJECT_COMPONENT_MISSING"
	}
	// Chart identity first: a chart version is never compared against an
	// application rule's versions or boundaries, nor the reverse.
	if reason := chartAvailability(subject, current, proposed); reason != "" {
		return MatchNone, reason
	}
	mode := subject.Match(current.Version, proposed.Version)
	if mode == MatchNone {
		// A pair outside the subject is an exclusion only when it does not
		// cross the release boundary the subject is about. A hop that does
		// cross it (beyond the horizon, at or above a restoration, wider
		// than the reviewed range) is not reviewed, which is not the same
		// as not applicable.
		if subject.crossesUnreviewed(current.Version, proposed.Version) {
			if subject.Crossing != nil {
				return MatchNone, ReasonCrossingNotReviewed
			}
			return MatchNone, ReasonReleaseBoundaryNotReviewed
		}
		return MatchNone, "RULE_TRANSITION_NOT_REVIEWED"
	}
	// A crossing match compares versions across distributions only when both
	// sides come through a reviewed normaliser the rule lists. The hop
	// crosses the cited removal, so a distribution the rule does not list is
	// not reviewed rather than excluded.
	if mode == MatchCrossing && !subject.CrossingAdmits(current.Distribution, proposed.Distribution) {
		return MatchNone, ReasonCrossingNotReviewed
	}
	return mode, ""
}

func rangeSubjectAction(subject RuleTransition) string {
	return boundedAction(fmt.Sprintf(rangeSubjectActionTemplate, subject.Component, subject.Range.From.Gte, subject.Range.From.Lt, subject.Range.To.Gte, subject.Range.To.Lt), "no rule for declared transition; retain actual versions and request reviewed coverage: "+RequestCoverageURL)
}

func subjectAction(subject transition) string {
	return boundedAction(fmt.Sprintf("no rule for declared pair; reviewed scope %s %s -> %s; retain actual versions and request coverage: %s", subject.Component, subject.From, subject.To, RequestCoverageURL), "no rule for declared transition; retain actual versions and request reviewed coverage: "+RequestCoverageURL)
}

func discloseRangeMatch(claim *Claim, rule rule) {
	claim.SubjectMatch = &SubjectMatch{Mode: subjectMatchModeRange, AnchorFrom: rule.Subject.From, AnchorTo: rule.Subject.To, From: rule.Range.From, To: rule.Range.To}
	action := boundedAction(claim.NextAction+fmt.Sprintf(rangeNextActionSuffixTemplate, rule.Subject.From, rule.Subject.To), "")
	if action == "" {
		action = boundedAction(claim.NextAction+rangeNextActionSuffixShort, claim.NextAction)
	}
	claim.NextAction = action
}

// RequestCoverageURL is where a user asks for a rule that does not exist yet.
const RequestCoverageURL = "https://github.com/prufyx/prufyx/issues/new?template=project-knowledge.yml"

// withdrawnAction is the next action of a rule whose evidence was withdrawn.
const withdrawnAction = "this rule was withdrawn because its evidence could not be verified; use newer knowledge, or check this change by hand against its cited source"

// staleAction is the next action of a rule whose source check has expired. It names
// `prufyx db update` and a build from newer source; it does not claim that
// newer knowledge exists.
func staleAction(validUntil string) string {
	date, _, _ := strings.Cut(validUntil, "T")
	return boundedAction(fmt.Sprintf("the check of this rule expired on %s; run `prufyx db update` to fetch newer knowledge (a run with --knowledge=embedded or --knowledge-db ignores it), or build from newer source, or check this change by hand against its cited source", date),
		"the check of this rule expired; use newer knowledge, or check this change by hand against its cited source")
}

// factAction tells a user which fact the input lacks and exactly where and
// how to declare it. The input file is the only route every generic check
// reads, so the text names its keys: the fact goes in the "facts" list of the
// component on the named side, under "current" or "proposed". It names no
// package URL and no engine internals. A catalogue command cannot show the
// fact: the catalogue lists rules, not the facts they read.
func factAction(condition factCondition, set bool) string {
	value := `a "boolValue" or "enumValue"`
	switch {
	case set:
		value = `a "setValue"`
	case condition.BoolValue != nil:
		value = `a "boolValue"`
	case condition.EnumValue != "":
		value = `an "enumValue"`
	}
	return boundedAction(fmt.Sprintf("fact `%s` is missing from the input: declare it in the input file, in \"facts\" of the %s component, with \"state\": \"declared\" and %s", condition.FactID, condition.Side, value),
		"a fact this rule reads is missing from the input: declare it in the input file, in \"facts\" of the component, with \"state\": \"declared\" and its value")
}

// notApplicableAction explains a rule whose declared applicability fact does
// not match: the rule is outside what the input declares, and nothing is
// missing.
func notApplicableAction(condition factCondition) string {
	return boundedAction(fmt.Sprintf("this rule does not apply: the declared `%s` does not match its condition; no action is needed for this rule", condition.FactID),
		"this rule does not apply: a declared fact does not match its condition; no action is needed for this rule")
}

func dependencyAction(dependency componentCheck) string {
	name := dependency.Component
	if index := strings.LastIndex(name, "/"); index >= 0 {
		name = name[index+1:]
	}
	return boundedAction(fmt.Sprintf("the %s version is missing from the input: declare it in the input file; this rule requires %s %s", name, dependency.Comparison, dependency.Version),
		"a component version this rule requires is missing from the input: declare it in the input file")
}

// ReasonDependencyVersionNotComparable is the UNKNOWN reason of a
// require_component_version rule whose declared dependency version cannot be
// compared with the rule's bound.
const ReasonDependencyVersionNotComparable = "RULE_DEPENDENCY_VERSION_NOT_COMPARABLE"

func dependencyVersionAction(dependency componentCheck) string {
	name := dependency.Component
	if index := strings.LastIndex(name, "/"); index >= 0 {
		name = name[index+1:]
	}
	return boundedAction(fmt.Sprintf("the declared %s version cannot be compared: declare it as X.Y.Z in the input file; this rule requires %s %s", name, dependency.Comparison, dependency.Version),
		"a component version this rule requires cannot be compared: declare it as X.Y.Z in the input file")
}

func boundedAction(action, fallback string) string {
	if publicText(action) {
		return action
	}
	return fallback
}

func requiredFacts(rule rule) []RequiredFact {
	conditions := append([]factCondition(nil), rule.AppliesWhen...)
	if rule.Condition != nil {
		conditions = append(conditions, *rule.Condition)
	}
	if rule.SetCondition != nil {
		conditions = append(conditions, rule.SetCondition.fact())
	}
	result := make([]RequiredFact, 0, len(conditions))
	seen := make(map[string]struct{}, len(conditions))
	for _, condition := range conditions {
		fact := RequiredFact{Side: condition.Side, Component: condition.Component, FactID: condition.FactID}
		key := fact.Side + "\x00" + fact.Component + "\x00" + fact.FactID
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, fact)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Side != result[j].Side {
			return result[i].Side < result[j].Side
		}
		if result[i].Component != result[j].Component {
			return result[i].Component < result[j].Component
		}
		return result[i].FactID < result[j].FactID
	})
	return result
}

func findComponent(input inputDocument, side, componentID string) (inputComponent, bool) {
	components := input.Current.Components
	if side == "proposed" {
		components = input.Proposed.Components
	}
	for _, component := range components {
		if component.Component == componentID {
			return component, true
		}
	}
	return inputComponent{}, false
}

func findFact(input inputDocument, side, componentID, factID string) (inputFact, bool) {
	component, found := findComponent(input, side, componentID)
	if !found {
		return inputFact{}, false
	}
	for _, fact := range component.Facts {
		if fact.ID == factID {
			return fact, true
		}
	}
	return inputFact{}, false
}

func matchesCondition(fact inputFact, condition factCondition) bool {
	if condition.BoolValue != nil {
		return fact.BoolValue != nil && *fact.BoolValue == *condition.BoolValue
	}
	return fact.EnumValue == condition.EnumValue
}

func issueReport(report Report) Report {
	raw, _ := json.Marshal(report)
	report.seal, report.digest = &reportSeal{}, digestBytes(raw)
	return report
}

// MarshalReport seals a report for publication. The aggregate gate is the
// deliberate one: a non-UNKNOWN assessment is legal only when a structurally
// valid scope-completeness block is present whose own enumerated contents
// independently re-derive that same assessment. No block, no verdict —
// however many claims passed. See legalAssessment.
func MarshalReport(report Report) ([]byte, error) {
	if report.seal == nil || report.Schema != ReportSchema || !legalAssessment(report) || report.InputAuthority != InputAuthority || report.RulesAuthority != RulesAuthority || scopeDigestFor(report.EngineContractDigest) == "" || !validClaimMatches(report) || !validSetClaims(report) || !validNoticeClaims(report) || !validBasisClaims(report) || !validSeverityClaims(report) || !validCrossingClaims(report) || !validReleaseBoundaryClaims(report) || !validCoveredClaims(report) || !validChartClaims(report) || !validNoticeSetClaims(report) || !validKubernetesWindowClaims(report) || !digestRE.MatchString(report.InputDigest) || !digestRE.MatchString(report.RuleSetDigest) || !digestRE.MatchString(report.PolicyDigest) || !digestRE.MatchString(report.RegistryDigest) || !validClaims(report.Claims) || !sameOmissions(report.Omissions, requiredOmissions(report.Assessment)) {
		return nil, ErrIntegrity
	}
	raw, err := json.Marshal(report)
	if err != nil || digestBytes(raw) != report.digest {
		return nil, ErrIntegrity
	}
	return raw, nil
}

func validClaims(claims []Claim) bool {
	for i, claim := range claims {
		reviewed, reviewedErr := parseUTC(claim.EvidenceReviewedAt)
		validUntil, validUntilErr := parseUTC(claim.EvidenceValidUntil)
		if ValidateBasis(claim.EvidenceBasis, claim.EvidenceExtractor, claim.EvidenceDerivedAt) != nil {
			return false
		}
		if (i > 0 && claims[i-1].RuleID >= claim.RuleID) || !idRE.MatchString(claim.RuleID) || !digestRE.MatchString(claim.RuleDigest) || (claim.Status != "PASS" && claim.Status != "BLOCKED" && claim.Status != "UNKNOWN" && claim.Status != StatusNotice && claim.Status != StatusNoKnownIssue && claim.Status != StatusUnsupported && claim.Status != StatusWithinStatedWindow) || !reasonRE.MatchString(claim.ReasonCode) || !publicText(claim.NextAction) || !validRequiredFacts(claim.RequiredFacts) || reviewedErr != nil || validUntilErr != nil || !validUntil.After(reviewed) || (claim.EvidenceFreshness != "current" && claim.EvidenceFreshness != "stale" && claim.EvidenceFreshness != "withdrawn" && claim.EvidenceFreshness != "clock_before_review" && claim.EvidenceFreshness != FreshnessPinned) {
			return false
		}
		// A pinned claim's validUntil is exactly its reviewedAt plus the
		// pinned lease length, so no signed report can carry a pinned claim
		// with any other window.
		if claim.EvidenceFreshness == FreshnessPinned {
			if want, err := PinnedValidUntil(claim.EvidenceReviewedAt); err != nil || claim.EvidenceValidUntil != want {
				return false
			}
		}
	}
	return true
}

// validClaimMatches binds range disclosures to the engine contract: a report
// under the exact-only contract carries none, and every disclosure present is
// a well-formed range that holds its own anchor.
func validClaimMatches(report Report) bool {
	for _, claim := range report.Claims {
		match := claim.SubjectMatch
		if match == nil {
			continue
		}
		if (report.EngineContractDigest != engineContractDigestRanged() && report.EngineContractDigest != engineContractDigestSet() && report.EngineContractDigest != engineContractDigestNotice() && report.EngineContractDigest != engineContractDigestBasis() && !atLeastSeverityContract(report.EngineContractDigest)) || match.Mode != subjectMatchModeRange || claim.Status == "UNKNOWN" && claim.ReasonCode == "RULE_TRANSITION_NOT_REVIEWED" {
			return false
		}
		if !validAnchorVersion(match.AnchorFrom) || !validAnchorVersion(match.AnchorTo) || !inBound(match.AnchorFrom, match.From) || !inBound(match.AnchorTo, match.To) {
			return false
		}
		if c, ok := compareVersions(match.From.Lt, match.To.Gte); !ok || c > 0 {
			return false
		}
	}
	return true
}

func validRequiredFacts(facts []RequiredFact) bool {
	if len(facts) > 9 {
		return false
	}
	for index, fact := range facts {
		if (index > 0 && requiredFactKey(facts[index-1]) >= requiredFactKey(fact)) || (fact.Side != "current" && fact.Side != "proposed") || !componentRE.MatchString(fact.Component) || !factIDRE.MatchString(fact.FactID) {
			return false
		}
	}
	return true
}

func requiredFactKey(fact RequiredFact) string {
	return fact.Side + "\x00" + fact.Component + "\x00" + fact.FactID
}

// Replay recomputes the report at its explicit original clock and requires
// byte equality. It is local replay, not signature or continuing freshness.
func Replay(input Input, rules RuleSet, now time.Time, expected []byte) (Report, error) {
	report, err := Evaluate(input, rules, now)
	if err != nil {
		return Report{}, err
	}
	raw, err := MarshalReport(report)
	if err != nil {
		return Report{}, ErrIntegrity
	}
	if err := ReplayMismatch(raw, expected); err != nil {
		return Report{}, err
	}
	return report, nil
}

// ErrReplayOlderContract is returned when a stored report differs from its
// recomputation only in guidance text (nextAction): it was saved by a build
// whose next-action wording differs from this one. Every decision in it still
// matches, but replay requires the exact bytes, so it is refused and must be
// regenerated. It is not an integrity failure.
var ErrReplayOlderContract = errors.New("report from an older engine contract")

// ReplayMismatch compares a recomputed report with a stored one. It returns
// nil on byte equality,
// ErrReplayOlderContract when the two are equal once every nextAction string
// is removed, and ErrIntegrity otherwise.
func ReplayMismatch(recomputed, stored []byte) error {
	a, b := recomputed, stored
	if bytes.Equal(a, b) {
		return nil
	}
	if bytes.Equal(nextActionString.ReplaceAll(a, nextActionBlank), nextActionString.ReplaceAll(b, nextActionBlank)) {
		return ErrReplayOlderContract
	}
	return ErrIntegrity
}

// nextActionString matches one canonical `"nextAction":"..."` member. The
// report is canonical compact JSON, so every other byte must still match.
var (
	nextActionString = regexp.MustCompile(`"nextAction":"(?:[^"\\]|\\.)*"`)
	nextActionBlank  = []byte(`"nextAction":""`)
)
