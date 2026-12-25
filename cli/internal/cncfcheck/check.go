// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

type Report struct {
	Schema  string `json:"schema"`
	Project string `json:"project"`
	// Catalog is "community" for a project of the community catalog (outside
	// the embedded CNCF landscape catalog) and absent for a CNCF project, so
	// every report of a CNCF project keeps its bytes.
	Catalog             string                  `json:"catalog,omitempty"`
	Assessment          string                  `json:"assessment"`
	KnowledgeOrigin     string                  `json:"knowledgeOrigin"`
	KnowledgeRevision   string                  `json:"knowledgeRevision"`
	KnowledgePackDigest string                  `json:"knowledgePackDigest"`
	CatalogueDigest     string                  `json:"catalogueDigest"`
	InputFileDigest     string                  `json:"inputFileDigest"`
	RequestedRuleID     string                  `json:"requestedRuleId,omitempty"`
	SelectedRuleID      string                  `json:"selectedRuleId,omitempty"`
	SourceAuthority     string                  `json:"sourceAuthority"`
	RuntimeReproduced   int                     `json:"runtimeReproduced"`
	NetworkUsed         bool                    `json:"networkUsed"`
	NextAction          string                  `json:"nextAction"`
	Check               constraintengine.Report `json:"check"`
	// TrustPolicy is present only when the caller's trust policy left out
	// at least one candidate rule, so every report without exclusions keeps
	// its bytes.
	TrustPolicy *TrustPolicyDisclosure `json:"trustPolicy,omitempty"`
	// DeferredRules lists the rules of the project that were not evaluated
	// because they need facts this build does not register (a signed feed
	// newer than the build). They produce no claim; the report stays UNKNOWN
	// for them. Absent for every other report, so those keep their bytes.
	DeferredRules              []DeferredRule `json:"deferredRules,omitempty"`
	UnverifiedSemanticIdentity bool           `json:"unverifiedSemanticIdentity,omitempty"`
	seal                       *reportSeal
	digest                     string
	// skew is what the version-skew policy says about the input beyond the
	// claims. It only keeps ClaimExit from 0.
	skew kubeletSkew
}
type reportSeal struct{}

// kubeletSkew is the answer for the kubelet version skew of a kubernetes input
// that no claim of the report gives.
type kubeletSkew int

const (
	// kubeletSkewNotComputed is the zero value: the route that built the
	// report did not look. A kubernetes report in this state never exits 0.
	kubeletSkewNotComputed kubeletSkew = iota
	kubeletSkewAnswered
	// kubeletSkewNotStated: a whole input that states nothing about it.
	kubeletSkewNotStated
	// kubeletSkewDeclaredUnsupported: the input declares it unsupported and
	// no rule of the transition judged that declaration.
	kubeletSkewDeclaredUnsupported
)

const kubeletSkewFactID = "component.kubernetes.kubelet_version_skew_unsupported_for_target"

// KubeletSkewNote is the sentence a command prints beside a report whose exit
// code the version-skew policy changed; empty for every other report. It is
// not part of the report's bytes, so replay is unchanged.
func KubeletSkewNote(report Report) string {
	switch report.skew {
	case kubeletSkewNotStated:
		return "the input does not state the kubelet version skew: declare " + kubeletSkewFactID + " (true or false) as it is for your nodes"
	case kubeletSkewDeclaredUnsupported:
		return "BLOCKED by the version-skew policy: the input declares the kubelet version skew unsupported for the target; upgrade the kubelets that are outside it before the control plane"
	}
	return ""
}

// KubeletSkewState is for a route that builds its own outcome from the claims:
// notStated means it must not pass, unsupported means it is blocked.
func KubeletSkewState(report Report) (notStated, unsupported bool) {
	return report.skewOpen(), report.skew == kubeletSkewDeclaredUnsupported
}

// skewOpen reports that the kubelet skew keeps the report from a pass: the
// input states nothing about it, or a kubernetes report was never looked at.
func (r Report) skewOpen() bool {
	return r.skew == kubeletSkewNotStated || r.skew == kubeletSkewNotComputed && r.Project == "kubernetes"
}

// ClaimExitKubeletAside is ClaimExit with an unstated kubelet skew set aside.
// It is never an answer: a route uses it to tell whether the statement alone
// kept a report from exit 0, and so which other reasons to name beside it.
func ClaimExitKubeletAside(report Report) int {
	if report.skew == kubeletSkewNotStated {
		report.skew = kubeletSkewAnswered
	}
	return ClaimExit(report)
}

// kubeletSkewOf reads the declaration from the input. askWhenAbsent is true
// for a check of a whole input, which must state it to pass.
func kubeletSkewOf(project string, askWhenAbsent bool, inputRaw []byte, claims []constraintengine.Claim) kubeletSkew {
	if project != "kubernetes" {
		return kubeletSkewAnswered
	}
	type side struct {
		Components []struct {
			Facts []struct {
				ID        string `json:"id"`
				State     string `json:"state"`
				BoolValue *bool  `json:"boolValue"`
			} `json:"facts"`
		} `json:"components"`
	}
	var input struct {
		Current  side `json:"current"`
		Proposed side `json:"proposed"`
	}
	if json.Unmarshal(inputRaw, &input) != nil {
		return kubeletSkewAnswered // the engine's own parser has refused it
	}
	stated, unsupported := false, false
	for _, one := range []side{input.Current, input.Proposed} {
		for _, component := range one.Components {
			for _, fact := range component.Facts {
				if fact.ID == kubeletSkewFactID && fact.State == "declared" && fact.BoolValue != nil {
					stated, unsupported = true, unsupported || *fact.BoolValue
				}
			}
		}
	}
	switch {
	case !stated && askWhenAbsent:
		return kubeletSkewNotStated
	case !unsupported:
		return kubeletSkewAnswered
	}
	for _, claim := range claims {
		if claim.IsVerdictNeutral() || claim.IsBoundaryCovered() || claim.Status != "PASS" && claim.Status != "BLOCKED" {
			continue
		}
		for _, fact := range claim.RequiredFacts {
			if fact.FactID == kubeletSkewFactID {
				return kubeletSkewAnswered
			}
		}
	}
	return kubeletSkewDeclaredUnsupported
}

// TrustPolicy is the set of evidence bases whose rules a check evaluates.
// Rules of any other basis are left out when the rule document is
// assembled, and the report says how many. The zero value is the default
// policy: reviewed, mechanical, empirical and consensus; lead rules are left
// out unless the caller asks for them.
type TrustPolicy struct {
	required []string
}

// TrustPolicyDisclosure states the trust policy of a report that left out
// rules, and how many candidate rules it left out: ExcludedRules verdict
// rules, and ExcludedLeadRules lead rules, which never take part in a
// verdict.
type TrustPolicyDisclosure struct {
	RequiredBasis     []string `json:"requiredBasis"`
	ExcludedRules     int      `json:"excludedRules"`
	ExcludedLeadRules int      `json:"excludedLeadRules,omitempty"`
}

// DefaultTrustPolicy is the policy of a check that names none.
func DefaultTrustPolicy() TrustPolicy {
	return TrustPolicy{required: []string{constraintengine.BasisReviewed, constraintengine.BasisMechanical, constraintengine.BasisEmpirical, constraintengine.BasisConsensus}}
}

// ParseTrustPolicy reads a comma-separated list of evidence bases. Every
// token must be one of the closed vocabulary, once; an empty list is
// refused.
func ParseTrustPolicy(list string) (TrustPolicy, error) {
	if list == "" || len(list) > 256 {
		return TrustPolicy{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, token := range strings.Split(list, ",") {
		if !constraintengine.KnownBasis(token) || seen[token] {
			return TrustPolicy{}, ErrInvalid
		}
		seen[token] = true
	}
	policy := TrustPolicy{required: []string{}}
	for _, basis := range constraintengine.Bases() {
		if seen[basis] {
			policy.required = append(policy.required, basis)
		}
	}
	return policy, nil
}

// Bases lists the admitted bases in trust order.
func (p TrustPolicy) Bases() []string {
	if p.required == nil {
		return DefaultTrustPolicy().required
	}
	return append([]string(nil), p.required...)
}

// Admits reports whether a rule of this effective basis is evaluated.
func (p TrustPolicy) Admits(basis string) bool {
	for _, admitted := range p.Bases() {
		if admitted == constraintengine.EffectiveBasis(basis) {
			return true
		}
	}
	return false
}

// String is the policy as the comma-separated list ParseTrustPolicy reads.
func (p TrustPolicy) String() string { return strings.Join(p.Bases(), ",") }

// disclosure is the report field for a selection: nil when the policy left
// out no rule.
func (p TrustPolicy) disclosure(selected selection) *TrustPolicyDisclosure {
	if selected.excluded == 0 && selected.excludedLeads == 0 {
		return nil
	}
	return &TrustPolicyDisclosure{RequiredBasis: p.Bases(), ExcludedRules: selected.excluded, ExcludedLeadRules: selected.excludedLeads}
}

// validTrustPolicyDisclosure checks a report's disclosure: absent, or a
// positive count with a nonempty list of known bases in trust order.
func validTrustPolicyDisclosure(disclosure *TrustPolicyDisclosure) bool {
	if disclosure == nil {
		return true
	}
	if disclosure.ExcludedRules < 0 || disclosure.ExcludedLeadRules < 0 || disclosure.ExcludedRules+disclosure.ExcludedLeadRules == 0 || len(disclosure.RequiredBasis) == 0 {
		return false
	}
	policy, err := ParseTrustPolicy(strings.Join(disclosure.RequiredBasis, ","))
	return err == nil && strings.Join(policy.Bases(), ",") == strings.Join(disclosure.RequiredBasis, ",")
}

// trustPolicyNextAction is the next action of a report whose rules the trust
// policy left out entirely.
const trustPolicyNextAction = "the trust policy left out every rule for this check; the result stays UNKNOWN unless you admit more evidence bases"

// Checker evaluates embedded knowledge under one trust policy. Its zero
// value uses the default policy; the package-level functions are the zero
// Checker's methods.
type Checker struct {
	policy TrustPolicy
}

// WithTrustPolicy returns a Checker that evaluates under policy.
func WithTrustPolicy(policy TrustPolicy) Checker { return Checker{policy: policy} }

// load returns the embedded bundle carrying the checker's trust policy.
func (c Checker) load() (bundle, error) {
	b, err := load()
	if err != nil {
		return bundle{}, err
	}
	b.policy = c.policy
	return b, nil
}

// Check uses only the selected project's embedded rules. Local input is parsed
// against the compiled registry; there is no external rule input or fallback.
func Check(project string, inputRaw []byte, now time.Time) (Report, error) {
	return Checker{}.Check(project, inputRaw, now)
}

// Check is Check under the checker's trust policy.
func (c Checker) Check(project string, inputRaw []byte, now time.Time) (Report, error) {
	b, err := c.load()
	if err != nil {
		return Report{}, err
	}
	return b.check(project, "", inputRaw, now)
}

// ValidateCanonicalInput verifies a prepared input against the compiled CNCF
// registry without evaluating a rule or reading external state.
func ValidateCanonicalInput(project string, inputRaw []byte) error {
	b, err := load()
	if err != nil {
		return err
	}
	if !b.hasProject(project) {
		return ErrInvalid
	}
	if _, _, err := parseGuarded(inputRaw, b.registry); err != nil {
		return invalidReason(err)
	}
	return nil
}

// CheckRule evaluates one closed maintainer-selected rule. It is intended for
// native routes whose parser inspected exactly that capability. Callers cannot
// use it to suppress arbitrary unknown claims: the rule must belong to project.
func CheckRule(project, ruleID string, inputRaw []byte, now time.Time) (Report, error) {
	return Checker{}.CheckRule(project, ruleID, inputRaw, now)
}

// CheckRule is CheckRule under the checker's trust policy. A selected rule
// the policy leaves out yields a report without claims.
func (c Checker) CheckRule(project, ruleID string, inputRaw []byte, now time.Time) (Report, error) {
	b, err := c.load()
	if err != nil {
		return Report{}, err
	}
	if ruleID == "" {
		return Report{}, ErrInvalid
	}
	return b.check(project, ruleID, inputRaw, now)
}

func (b bundle) check(project, selectedRuleID string, inputRaw []byte, now time.Time) (Report, error) {
	if !b.hasCheckableProject(project) {
		return Report{}, ErrInvalid
	}
	input, _, err := parseGuarded(inputRaw, b.registry)
	if err != nil {
		return Report{}, invalidReason(err)
	}
	var selected selection
	if selectedRuleID != "" {
		owned, ownershipErr := b.ownsRuleID(project, selectedRuleID)
		if ownershipErr != nil {
			return Report{}, ErrIntegrity
		}
		if !owned {
			return Report{}, ErrInvalid
		}
		selected, err = b.selectRule(project, selectedRuleID)
	} else {
		selected, err = b.selectForInput(project, inputRaw)
	}
	if err != nil {
		return Report{}, ErrIntegrity
	}
	return b.reportSelection(project, selectedRuleID, false, input, selected, inputRaw, now)
}

// RegisteredFact reports whether the compiled fact registry declares id. A
// native adapter uses it to emit only facts that a published rule can consume.
func RegisteredFact(id string) bool {
	for _, definition := range compiledDefinitions() {
		if definition.ID == id {
			return true
		}
	}
	return false
}

// CheckFacts evaluates the project's embedded rules whose every condition and
// applicability fact is one of facts: exactly the rules a native adapter that
// derives those facts can decide. Rules about other evidence are neither run
// nor reported. When no such rule matches the transition, every rule of that
// family is evaluated, so the claims say why none applies; when the family is
// empty the report has no claims.
func CheckFacts(project string, facts []string, inputRaw []byte, now time.Time) (Report, error) {
	return Checker{}.CheckFacts(project, facts, inputRaw, now)
}

// CheckFacts is CheckFacts under the checker's trust policy.
func (c Checker) CheckFacts(project string, facts []string, inputRaw []byte, now time.Time) (Report, error) {
	b, err := c.load()
	if err != nil {
		return Report{}, err
	}
	return b.checkFacts(project, facts, inputRaw, now)
}

func (b bundle) checkFacts(project string, facts []string, inputRaw []byte, now time.Time) (Report, error) {
	if !b.hasCheckableProject(project) {
		return Report{}, ErrInvalid
	}
	input, _, err := parseGuarded(inputRaw, b.registry)
	if err != nil {
		return Report{}, invalidReason(err)
	}
	// An input that declares a chart hop is served by the chart selector;
	// every other input is selected exactly as before chart hops existed.
	charts, err := declaredCharts(inputRaw)
	if err != nil {
		return Report{}, ErrIntegrity
	}
	// Only a chart hop may name no fact: its chart rules that read no fact
	// (a Kubernetes minimum) are then the whole family.
	if len(facts) == 0 && len(charts) == 0 {
		return Report{}, ErrInvalid
	}
	var selected selection
	if len(charts) > 0 {
		selected, err = b.selectChartFamily(project, facts, inputRaw, charts)
	} else {
		selected, err = b.selectFamily(project, facts, inputRaw)
	}
	if err != nil {
		return Report{}, ErrIntegrity
	}
	return b.reportSelection(project, "", true, input, selected, inputRaw, now)
}

func (b bundle) report(project, selectedRuleID string, family bool, input constraintengine.Input, rules constraintengine.RuleSet, inputRaw []byte, now time.Time) (Report, error) {
	return b.reportSelection(project, selectedRuleID, family, input, selection{rules: rules}, inputRaw, now)
}

func (b bundle) reportSelection(project, selectedRuleID string, family bool, input constraintengine.Input, selected selection, inputRaw []byte, now time.Time) (Report, error) {
	result, err := constraintengine.EvaluateUpgrade(input, selected.rules, now)
	if err != nil {
		return Report{}, ErrInvalid
	}
	if _, err := constraintengine.MarshalReport(result); err != nil {
		return Report{}, ErrIntegrity
	}
	report := Report{
		Schema: "prufyx.io/cncf-source-check/v1alpha1", Project: project, Catalog: b.catalogOf(project), Assessment: "UNKNOWN",
		KnowledgeOrigin: "embedded", KnowledgeRevision: b.pack.Revision, KnowledgePackDigest: b.packDigest,
		CatalogueDigest: b.catalogueDigest, InputFileDigest: digest(inputRaw),
		RequestedRuleID: selectedRuleID,
		SourceAuthority: "PACKAGED_MAINTAINER_REVIEWED_SOURCE_RULES_NOT_RUNTIME_PROOF",
		NextAction:      "review each scoped claim; whole-upgrade behavior and runtime evidence remain unverified",
		Check:           result,
		TrustPolicy:     b.policy.disclosure(selected),
	}
	if b.external {
		report.KnowledgeOrigin, report.SourceAuthority = "external_declared", externalSourceAuthority
	}
	if selectedRuleID != "" && len(result.Claims) == 1 && result.Claims[0].RuleID == selectedRuleID {
		report.SelectedRuleID = selectedRuleID
		report.NextAction = "review the selected native-input claim; other project rules, configuration and whole-upgrade behavior remain unassessed"
	}
	if len(result.Claims) == 0 {
		if family {
			report.NextAction = "no reviewed rule for this native input is packaged; the result stays UNKNOWN until a maintainer publishes one for this transition"
		} else if selectedRuleID != "" {
			report.NextAction = "the selected reviewed native-input rule is unavailable; retain UNKNOWN and select knowledge that contains that exact rule"
		} else {
			report.NextAction = "no generic rules are packaged for this project; inspect its existing named checks in the catalogue or contribute an exact transition with primary source evidence"
		}
		if selected.excluded > 0 {
			report.NextAction = trustPolicyNextAction
		}
	}
	if _, downgraded, _ := guardRelnotesSets(inputRaw); downgraded && selected.excluded == 0 {
		for _, claim := range result.Claims {
			if claim.ReasonCode == "RULE_SET_FACT_INCOMPLETE" {
				report.NextAction = relnotesUnreviewedNextAction
				break
			}
		}
	}
	if deferred := deferredOf(b.pack, project); len(deferred) > 0 {
		report.DeferredRules = deferred
		report.NextAction = deferredNextAction + "; " + report.NextAction
	}
	// The note is not part of the report's bytes, so replay is unchanged.
	report.skew = kubeletSkewOf(project, !family && selectedRuleID == "", inputRaw, result.Claims)
	if b.unverifiedSemantic {
		report.UnverifiedSemanticIdentity = true
		report.NextAction = "selected target semantic identity is unverified; upgrade to a compatible reader; only independently verified embedded removal-crossing rules were evaluated"
	}
	report.seal = &reportSeal{}
	raw, err := json.Marshal(report)
	if err != nil {
		return Report{}, ErrIntegrity
	}
	report.digest = digest(raw)
	return report, nil
}

func MarshalReport(report Report) ([]byte, error) {
	if report.seal == nil || report.Assessment != "UNKNOWN" || report.NetworkUsed || report.RuntimeReproduced != 0 || !validTrustPolicyDisclosure(report.TrustPolicy) {
		return nil, ErrIntegrity
	}
	if _, err := constraintengine.MarshalReport(report.Check); err != nil {
		return nil, ErrIntegrity
	}
	raw, err := json.Marshal(report)
	if err != nil || digest(raw) != report.digest {
		return nil, ErrIntegrity
	}
	return raw, nil
}

// Replay checks exact local bytes at the explicitly supplied original clock.
// It does not claim continuing source freshness, non-revocation or a signature.
func Replay(project string, inputRaw []byte, now time.Time, expected []byte) (Report, error) {
	return Checker{}.Replay(project, inputRaw, now, expected)
}

// Replay is Replay under the checker's trust policy, which must be the
// policy the original report was made with.
func (c Checker) Replay(project string, inputRaw []byte, now time.Time, expected []byte) (Report, error) {
	if len(expected) == 0 || len(expected) > 4<<20 {
		return Report{}, ErrInvalid
	}
	report, err := c.Check(project, inputRaw, now)
	if err != nil {
		return Report{}, err
	}
	raw, err := MarshalReport(report)
	if err != nil {
		return Report{}, ErrIntegrity
	}
	if err := constraintengine.ReplayMismatch(append(raw, '\n'), expected); err != nil {
		if errors.Is(err, constraintengine.ErrReplayOlderContract) {
			return Report{}, err
		}
		return Report{}, ErrIntegrity
	}
	return report, nil
}

// ClaimExit concerns only the selected nonempty set of source constraints.
// Claims of one-way notice and lead rules are informational and never take
// part: a report holding nothing else exits as one without claims. A
// NO_KNOWN_ISSUE claim is not a pass: it exits as unknown. An UNSUPPORTED
// claim (a combination outside its documented support range) is neither a
// pass nor a blocker: it exits as unknown, and a blocker still exits 10.
// A report holding a claim of a rule that reads a custom-resource version
// set never exits 0 (see ReadsCustomResourceVersions).
func ClaimExit(report Report) int {
	if _, err := MarshalReport(report); err != nil {
		return 3
	}
	if report.skew == kubeletSkewDeclaredUnsupported {
		return 10
	}
	// A verdict rule the trust policy left out was not evaluated: the
	// result cannot be a pass.
	decided, unknown := 0, report.skewOpen() || report.UnverifiedSemanticIdentity || len(report.DeferredRules) > 0 || (report.TrustPolicy != nil && report.TrustPolicy.ExcludedRules > 0)
	for _, claim := range report.Check.Claims {
		if claim.IsVerdictNeutral() || claim.IsBoundaryCovered() {
			// A boundary-covered claim is answered by its covering claim,
			// which MarshalReport above bound to this report.
			continue
		}
		decided++
		switch claim.Status {
		case "BLOCKED":
			return 10
		case "PASS":
		case constraintengine.StatusUnsupported:
			unknown = true
		default:
			unknown = true
		}
	}
	// A pre-release is provisional: this route never passes it.
	if decided == 0 || unknown || report.Check.HasPreReleaseInput() {
		return 11
	}
	for _, claim := range report.Check.Claims {
		if ReadsCustomResourceVersions(claim) {
			return 11
		}
	}
	return 0
}

// invalidReason is ErrInvalid, or ErrMemberSpelling (also ErrInvalid) when the
// refusal is a flag name spelled other than the project spells it.
func invalidReason(err error) error {
	if errors.Is(err, ErrMemberSpelling) {
		return ErrMemberSpelling
	}
	return ErrInvalid
}
