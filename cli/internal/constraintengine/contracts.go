// SPDX-License-Identifier: AGPL-3.0-only

// Package constraintengine evaluates a deliberately small, data-only set of
// source-referenced compatibility constraints. It has no reader, downloader, or
// cluster capability: callers must explicitly declare minimized facts.
package constraintengine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/prufyx/prufyx/cli/internal/k8sversion"
)

const (
	InputSchema = "prufyx.io/operator-declared-constraint-input/v1alpha1"
	RulesSchema = "prufyx.io/deterministic-constraint-rules/v1alpha1"
	// RulesSchemaRanged is carried by, and only by, a rule document holding at
	// least one rule with a reviewed version range. Binaries that predate
	// ranges reject it outright rather than reading a range as its anchor.
	RulesSchemaRanged = "prufyx.io/deterministic-constraint-rules/v1alpha2"
	ReportSchema      = "prufyx.io/deterministic-constraint-report/v1alpha1"
	InputAuthority    = "OPERATOR_DECLARED_MINIMIZED"
	RulesAuthority    = "DECLARED_RULE_SOURCE_REFERENCES"
	EngineVersion     = "deterministic-constraint-engine-v1"

	// ScopeDeclaration is the caller's statement that the declared component
	// set is exactly the set under evaluation. It is checked against the
	// bundle at parse time; it is never accepted on assertion alone.
	ScopeDeclaration = "OPERATOR_DECLARED_COMPLETE_COMPONENT_SET"
	// CorpusAttestation is the rule maintainer's statement that, at this rule
	// revision, the document holds every reviewed rule whose subject is one of
	// the listed components. It is a statement about the corpus, not a
	// compatibility claim about any project.
	CorpusAttestation = "COMPLETE_REVIEWED_RULES_FOR_LISTED_COMPONENTS"
	// ScopeContractVersion identifies the scope-completeness contract. It is
	// deliberately separate from EngineVersion: the four constraint operators
	// and their semantics are unchanged by this mechanism.
	ScopeContractVersion = "scope-completeness-contract-v1"
	// ScopeContractVersionRanged adds the anchor-review condition for rule
	// documents that carry ranges. Exact-only documents keep the v1 contract
	// and its digest, so their reports replay byte-identically.
	ScopeContractVersionRanged = "scope-completeness-contract-v2"

	// AssessmentUnknown is the only aggregate a report without genuine
	// scope-completeness evidence may carry.
	AssessmentUnknown = "UNKNOWN"
	// AssessmentBlocked reports at least one applicable, decided blocker.
	AssessmentBlocked = "BLOCKED"
	// AssessmentScopeCompletePass states only that every constraint applicable
	// to the declared component set was evaluated and passed. It is not SAFE
	// and it makes no statement about anything outside the declared scope.
	AssessmentScopeCompletePass = "SCOPE_COMPLETE_PASS"

	ApplicabilityApplicable    = "APPLICABLE"
	ApplicabilityNotApplicable = "NOT_APPLICABLE"
	ApplicabilityUndetermined  = "UNDETERMINED"
	applicabilityOutOfScope    = "OUT_OF_SCOPE"

	omissionDeclaredInput          = "OPERATOR_DECLARED_INPUT_NOT_LIVE_OBSERVATION"
	omissionWholeUpgradeNotChecked = "WHOLE_UPGRADE_COMPATIBILITY_NOT_EVALUATED"
	omissionWholeUpgradeScoped     = "WHOLE_UPGRADE_COMPATIBILITY_LIMITED_TO_DECLARED_COMPONENT_SCOPE"

	unresolvedComponentNotAttested = "SCOPE_COMPONENT_NOT_ATTESTED"
	unresolvedApplicability        = "APPLICABILITY_UNDETERMINED"
	unresolvedNoApplicableRule     = "NO_APPLICABLE_RULE_FOR_COMPONENT"

	maxInputBytes = 1 << 20
	maxRulesBytes = 1 << 20
	maxComponents = 128
	maxFacts      = 64
	// one fact per supported project, with headroom; a reviewed constant, never selected by rule data
	maxCompiledRegistryFacts = 2048
	maxRules                 = 512
	maxSources               = MaxSources
	maxStringBytes           = 256
)

// MaxSources is the most sources one rule or record may cite. Extractors
// that cite one source per release check it to withhold a pair on its own.
const MaxSources = 8

// MaxCompiledRegistryFacts is the cap on the number of facts a compiled
// registry may define (see NewCompiledRegistry). It is exported so knowledge
// checks can report how close the registry is to it.
const MaxCompiledRegistryFacts = maxCompiledRegistryFacts

// MaxRegistryFacts is the cap on the number of facts a registry built with
// NewRegistry may define.
const MaxRegistryFacts = maxFacts

var (
	ErrInvalid   = errors.New("invalid constraint engine input")
	ErrIntegrity = errors.New("constraint engine integrity failure")

	digestRE    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	componentRE = regexp.MustCompile(`^pkg:[a-z0-9][a-z0-9+._/-]{2,255}$`)
	versionRE   = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	idRE        = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	reasonRE    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)
	factIDRE    = regexp.MustCompile(`^component\.[a-z0-9][a-z0-9_-]{0,63}\.[a-z0-9][a-z0-9_-]{0,127}$`)
	gitRevision = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

type FactType string

const (
	FactBool FactType = "bool"
	FactEnum FactType = "enum"
)

// FactDefinition is compiled into the executable. Rules may reference only
// facts supplied by this registry; signed rule data cannot expand collection.
type FactDefinition struct {
	ID         string   `json:"id"`
	Component  string   `json:"component"`
	Type       FactType `json:"type"`
	EnumTokens []string `json:"enumTokens"`
}

type Registry struct {
	definitions map[string]FactDefinition
	digest      string
}

// EmptyRegistry is the shipping default until reviewed project facts are added
// in a separate change.
func EmptyRegistry() Registry {
	registry := Registry{definitions: map[string]FactDefinition{}}
	registry.digest = registryDigest(registry.definitions)
	return registry
}

// NewRegistry accepts at most maxFacts definitions. This generic constructor
// also bounds per-component input facts and enum tokens through maxFacts.
func NewRegistry(definitions []FactDefinition) (Registry, error) {
	return newRegistry(definitions, maxFacts)
}

// NewCompiledRegistry accepts the fixed larger compiled-profile definition
// bound. It does not change input fact, enum-token, rule, or source limits.
// Signed rule data cannot select a capacity or add definitions.
func NewCompiledRegistry(definitions []FactDefinition) (Registry, error) {
	return newRegistry(definitions, maxCompiledRegistryFacts)
}

func newRegistry(definitions []FactDefinition, definitionLimit int) (Registry, error) {
	if len(definitions) > definitionLimit {
		return Registry{}, fmt.Errorf("fact registry cardinality: %w", ErrInvalid)
	}
	result := EmptyRegistry()
	for _, definition := range definitions {
		if !factIDRE.MatchString(definition.ID) || !componentRE.MatchString(definition.Component) || len(definition.ID) > maxStringBytes {
			return Registry{}, fmt.Errorf("fact id: %w", ErrInvalid)
		}
		if _, exists := result.definitions[definition.ID]; exists {
			return Registry{}, fmt.Errorf("duplicate fact id: %w", ErrInvalid)
		}
		copy := FactDefinition{ID: definition.ID, Component: definition.Component, Type: definition.Type, EnumTokens: append([]string(nil), definition.EnumTokens...)}
		switch copy.Type {
		case FactBool:
			if len(copy.EnumTokens) != 0 {
				return Registry{}, fmt.Errorf("boolean enum tokens: %w", ErrInvalid)
			}
		case FactSet:
			if len(copy.EnumTokens) != 0 {
				return Registry{}, fmt.Errorf("set enum tokens: %w", ErrInvalid)
			}
		case FactEnum:
			if len(copy.EnumTokens) == 0 || len(copy.EnumTokens) > maxFacts {
				return Registry{}, fmt.Errorf("enum token count: %w", ErrInvalid)
			}
			sort.Strings(copy.EnumTokens)
			for i, token := range copy.EnumTokens {
				if !idRE.MatchString(token) || len(token) > maxStringBytes || (i > 0 && token == copy.EnumTokens[i-1]) {
					return Registry{}, fmt.Errorf("enum token: %w", ErrInvalid)
				}
			}
		default:
			return Registry{}, fmt.Errorf("fact type: %w", ErrInvalid)
		}
		result.definitions[copy.ID] = copy
	}
	result.digest = registryDigest(result.definitions)
	return result, nil
}

func (r Registry) definition(id string) (FactDefinition, bool) {
	definition, ok := r.definitions[id]
	return definition, ok
}

func (r Registry) Digest() string { return r.digest }

// Definitions returns copies of the registry's definitions sorted by ID, each
// as the registry holds it (enum tokens sorted, no tokens as nil).
func (r Registry) Definitions() []FactDefinition {
	values := make([]FactDefinition, 0, len(r.definitions))
	for _, definition := range r.definitions {
		values = append(values, FactDefinition{ID: definition.ID, Component: definition.Component, Type: definition.Type, EnumTokens: append([]string(nil), definition.EnumTokens...)})
	}
	sort.Slice(values, func(i, j int) bool { return values[i].ID < values[j].ID })
	return values
}

// Document returns the exact bytes Digest is the sha256 of.
func (r Registry) Document() []byte {
	raw, _ := json.Marshal(registryDocument(r.definitions))
	return raw
}

func registryDigest(definitions map[string]FactDefinition) string {
	return digestJSON(registryDocument(definitions))
}

func registryDocument(definitions map[string]FactDefinition) any {
	values := make([]FactDefinition, 0, len(definitions))
	for _, definition := range definitions {
		values = append(values, definition)
	}
	sort.Slice(values, func(i, j int) bool { return values[i].ID < values[j].ID })
	return struct {
		Facts []FactDefinition `json:"facts"`
	}{Facts: values}
}

type inputDocument struct {
	Schema    string    `json:"schema"`
	Authority string    `json:"authority"`
	Current   inputSide `json:"current"`
	Proposed  inputSide `json:"proposed"`
	// Scope is optional. When absent the document marshals exactly as it did
	// before this field existed, so every previously issued input digest,
	// report digest, and replay is unchanged.
	Scope *inputScope `json:"scope,omitempty"`
}

type inputScope struct {
	Declaration string   `json:"declaration"`
	Components  []string `json:"components"`
}

type inputSide struct {
	Components []inputComponent `json:"components"`
}

type inputComponent struct {
	Component string `json:"component"`
	Version   string `json:"version"`
	// Distribution is optional: the reviewed distribution whose normaliser
	// produced Version (crossing.go). Absent means a plain upstream version,
	// and an input without it marshals and digests exactly as before.
	Distribution string `json:"distribution,omitempty"`
	// Chart is optional: the chart this component is declared through, in
	// which case Version is the chart version (chart.go). Absent means an
	// application version, and an input without it marshals and digests
	// exactly as before.
	Chart *ChartRef   `json:"chart,omitempty"`
	Facts []inputFact `json:"facts"`
}

type inputFact struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	BoolValue *bool  `json:"boolValue,omitempty"`
	EnumValue string `json:"enumValue,omitempty"`
	// SetValue is present only for a declared set fact, so every input
	// without one marshals and digests exactly as before set facts existed.
	SetValue *SetValue `json:"setValue,omitempty"`
}

// Input is an opaque parser-issued capability. Its seal establishes only that
// minimized declared data parsed and bound to a registry; it is not evidence
// of live-cluster observation.
type Input struct {
	document       inputDocument
	digest         string
	registryDigest string
	seal           *inputSeal
}
type inputSeal struct{}

func (i Input) Valid() bool { return i.seal != nil && i.digest == digestJSON(i.document) }
func (i Input) Digest() (string, error) {
	if !i.Valid() {
		return "", ErrIntegrity
	}
	return i.digest, nil
}

type ruleDocument struct {
	Schema       string `json:"schema"`
	Revision     string `json:"revision"`
	PolicyID     string `json:"policyId"`
	PolicyDigest string `json:"policyDigest"`
	Rules        []rule `json:"rules"`
	// Corpus is optional and carries the same digest-stability property as
	// inputDocument.Scope. A rule document assembled by filtering a larger
	// pack must not carry it.
	Corpus *ruleCorpus `json:"corpus,omitempty"`
}

type ruleCorpus struct {
	Completeness string   `json:"completeness"`
	Components   []string `json:"components"`
}

type rule struct {
	ID       string     `json:"id"`
	Operator string     `json:"operator"`
	Subject  transition `json:"subject"`
	// Range is optional. When absent the rule marshals, digests, and matches
	// exactly as it did before ranges existed.
	Range     *VersionRange  `json:"range,omitempty"`
	Condition *factCondition `json:"condition,omitempty"`
	// SetCondition is used only by forbid_set_member. When absent the rule
	// marshals and digests exactly as before the operator existed.
	SetCondition *setCondition   `json:"setCondition,omitempty"`
	AppliesWhen  []factCondition `json:"appliesWhen,omitempty"`
	Dependency   *componentCheck `json:"dependency,omitempty"`
	Intermediate string          `json:"intermediate,omitempty"`
	// Severity is optional and only "unsupported" on a
	// require_component_version rule (severity.go). When absent the rule
	// marshals, digests and evaluates exactly as before the field existed.
	Severity string `json:"severity,omitempty"`
	// Crossing is optional and only on a forbid operator (crossing.go). When
	// absent the rule marshals, digests and evaluates exactly as before the
	// field existed.
	Crossing *CrossingSpec `json:"crossing,omitempty"`
	// Window is used only by require_kubernetes_window. When absent the rule
	// marshals, digests and evaluates exactly as before the field existed.
	Window     *kubernetesWindow `json:"window,omitempty"`
	Evidence   evidence          `json:"evidence"`
	ReasonCode string            `json:"reasonCode"`
	NextAction string            `json:"nextAction"`
}

type transition struct {
	Component string `json:"component"`
	// Chart is optional (chart.go). When absent the rule marshals, digests
	// and matches exactly as before the field existed.
	Chart *ChartRef `json:"chart,omitempty"`
	// From and To are the anchor pair of every rule but a window rule, which
	// states a project line instead (kubernetes_window.go): there they are
	// absent and Line, PatchFrom and PatchTo are present. A rule that is not a
	// window rule marshals and digests exactly as before the fields existed.
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	Line      string `json:"line,omitempty"`
	PatchFrom string `json:"patchFrom,omitempty"`
	PatchTo   string `json:"patchTo,omitempty"`
}

type factCondition struct {
	Side      string `json:"side"`
	Component string `json:"component"`
	FactID    string `json:"factId"`
	BoolValue *bool  `json:"boolValue,omitempty"`
	EnumValue string `json:"enumValue,omitempty"`
}

type componentCheck struct {
	Side       string `json:"side"`
	Component  string `json:"component"`
	Comparison string `json:"comparison"`
	Version    string `json:"version"`
}

type evidence struct {
	State string `json:"state"`
	// Basis, Extractor and DerivedAt are optional provenance. They are parsed
	// strictly and reported. Only a consensus or lead basis changes what the
	// rule may decide (basis.go), and only under the basis contract. A rule
	// that omits them marshals, digests and evaluates exactly as before they
	// existed; an absent basis means the rule was reviewed by a maintainer.
	Basis string `json:"basis,omitempty"`
	// Lease is optional: absent or "time" is the time lease, "pinned" the
	// fixed-version lease (lease.go). A rule without it marshals, digests and
	// evaluates exactly as before the field existed.
	Lease      string           `json:"lease,omitempty"`
	Extractor  *Extractor       `json:"extractor,omitempty"`
	DerivedAt  string           `json:"derivedAt,omitempty"`
	ReviewedAt string           `json:"reviewedAt"`
	// ValidUntil is absent only for a rule whose kind may omit its end
	// (recordend.go).
	ValidUntil string           `json:"validUntil,omitempty"`
	Sources    []SourceEvidence `json:"sources"`
}

// Evidence basis values. A rule is interpreted by a person (reviewed) or
// derived from pinned upstream source by a versioned extractor (mechanical);
// see basis.go for empirical, consensus and lead. Absent means reviewed.
const (
	BasisReviewed   = "reviewed"
	BasisMechanical = "mechanical"
)

// Extractor identifies the versioned program that derived a mechanical rule.
// CodeDigest is the sha256 of the extractor's source at build time.
type Extractor struct {
	ID         string `json:"id"`
	Version    string `json:"version"`
	CodeDigest string `json:"codeDigest"`
}

// EffectiveBasis resolves an evidence basis token: absent is reviewed.
func EffectiveBasis(basis string) string {
	if basis == "" {
		return BasisReviewed
	}
	return basis
}

// ValidateBasis checks the provenance fields of one rule's evidence against
// the closed vocabulary (Bases): a reviewed rule (or one without a basis)
// carries neither extractor nor derivedAt; a mechanical rule must name its
// extractor and the UTC time it was derived; an empirical, consensus or lead
// rule must carry the UTC time it was derived and no extractor. The
// extractor identity is a public id, a strict three-part version and a
// sha256 code digest.
//
// What a basis may decide is a separate question (BasisMayBlock,
// BasisMayPass). Callers whose records only a person or an extractor may
// produce use ValidateReviewedOrMechanicalBasis.
func ValidateBasis(basis string, extractor *Extractor, derivedAt string) error {
	switch basis {
	case "", BasisReviewed:
		if extractor != nil || derivedAt != "" {
			return fmt.Errorf("extractor and derivedAt are only valid for a mechanical rule: %w", ErrInvalid)
		}
	case BasisEmpirical, BasisConsensus, BasisLead:
		if extractor != nil || derivedAt == "" {
			return fmt.Errorf("an empirical, consensus or lead rule requires derivedAt and no extractor: %w", ErrInvalid)
		}
		if _, err := parseUTC(derivedAt); err != nil {
			return fmt.Errorf("derivedAt: %w", ErrInvalid)
		}
	case BasisMechanical:
		if extractor == nil || derivedAt == "" {
			return fmt.Errorf("a mechanical rule requires extractor and derivedAt: %w", ErrInvalid)
		}
		if !idRE.MatchString(extractor.ID) || !validVersion(extractor.Version) || !digestRE.MatchString(extractor.CodeDigest) {
			return fmt.Errorf("extractor identity: %w", ErrInvalid)
		}
		if _, err := parseUTC(derivedAt); err != nil {
			return fmt.Errorf("derivedAt: %w", ErrInvalid)
		}
	default:
		return fmt.Errorf("evidence basis: %w", ErrInvalid)
	}
	return nil
}

// ValidateReviewedOrMechanicalBasis is ValidateBasis restricted to the two
// bases a person or a versioned extractor produce. Records outside the rule
// engine that do not define what a model-derived basis may decide refuse
// every other basis.
func ValidateReviewedOrMechanicalBasis(basis string, extractor *Extractor, derivedAt string) error {
	if basis != "" && basis != BasisReviewed && basis != BasisMechanical {
		return fmt.Errorf("evidence basis must be reviewed or mechanical: %w", ErrInvalid)
	}
	return ValidateBasis(basis, extractor, derivedAt)
}

type SourceEvidence struct {
	ID            string `json:"id"`
	URL           string `json:"url"`
	Revision      string `json:"revision"`
	ContentDigest string `json:"contentDigest"`
	StartLine     int    `json:"startLine"`
	EndLine       int    `json:"endLine"`
}

type RuleSet struct {
	document       ruleDocument
	digest         string
	registryDigest string
	ranged         bool
	setOperator    bool
	notice         bool
	basis          bool
	severity       bool
	crossing       bool
	chart          bool
	chartNotice    bool
	chartRanged    bool
	// kubernetesWindow is set by the schema alone (kubernetes_window.go).
	kubernetesWindow bool
	// boundaryCovered is set by the schema alone (boundary_cover.go).
	boundaryCovered bool
	seal            *ruleSetSeal
}
type ruleSetSeal struct{}

func (r RuleSet) Valid() bool { return r.seal != nil && r.digest == digestJSON(r.document) }
func (r RuleSet) Digest() (string, error) {
	if !r.Valid() {
		return "", ErrIntegrity
	}
	return r.digest, nil
}

type Claim struct {
	RuleID             string `json:"ruleId"`
	RuleDigest         string `json:"ruleDigest"`
	Operator           string `json:"operator"`
	Status             string `json:"status"`
	ReasonCode         string `json:"reasonCode"`
	NextAction         string `json:"nextAction"`
	EvidenceReviewedAt string `json:"evidenceReviewedAt"`
	EvidenceValidUntil string `json:"evidenceValidUntil,omitempty"`
	EvidenceFreshness  string `json:"evidenceFreshness"`
	// EvidenceBasis, EvidenceExtractor and EvidenceDerivedAt disclose how the
	// rule was produced. They are present only when the rule declares a basis,
	// so a claim from a rule without one serializes exactly as before; absent
	// means the rule was reviewed by a maintainer.
	EvidenceBasis     string           `json:"evidenceBasis,omitempty"`
	EvidenceExtractor *Extractor       `json:"evidenceExtractor,omitempty"`
	EvidenceDerivedAt string           `json:"evidenceDerivedAt,omitempty"`
	RequiredFacts     []RequiredFact   `json:"requiredFacts"`
	Sources           []SourceEvidence `json:"sources"`
	// SubjectMatch is present only when the transition matched the rule's
	// reviewed range rather than its exact anchor pair. Exact matches omit it,
	// so exact-rule claims serialize exactly as before ranges existed.
	SubjectMatch *SubjectMatch `json:"subjectMatch,omitempty"`
	// MatchedMembers is present only on a BLOCKED forbid_set_member claim:
	// the forbidden members found in the declared set. Every other claim
	// omits it and serializes exactly as before the operator existed.
	MatchedMembers []string `json:"matchedMembers,omitempty"`
	// Severity discloses the severity of a support-range rule. It is present
	// only when the rule declares one, so every other claim serializes
	// exactly as before the field existed.
	Severity string `json:"severity,omitempty"`
	// CrossingMatch discloses a removal-crossing match. It is present only
	// on a claim whose subject matched by crossing, so every other claim
	// serializes exactly as before the field existed.
	CrossingMatch *CrossingMatch `json:"crossingMatch,omitempty"`
	// MissingMembers is present only on a BLOCKED require_set_member claim:
	// the required members absent from the complete declared set. Every
	// other claim omits it and serializes exactly as before the operator
	// existed.
	MissingMembers []string `json:"missingMembers,omitempty"`
	// CoveringRuleID names the exact rule that answered a boundary question
	// (boundary_cover.go). It is present only under the boundary-covered
	// contract, so every other claim serializes exactly as before.
	CoveringRuleID string `json:"coveringRuleId,omitempty"`
	// KubernetesWindow discloses the row of a window claim. It is present on
	// every claim of a window document and on no other claim, so every other
	// claim serializes exactly as before the operator existed.
	KubernetesWindow *KubernetesWindowMatch `json:"kubernetesWindow,omitempty"`
}

// SubjectMatch discloses a range match: the reviewed anchor pair and the
// reviewed bounds the declared transition fell inside.
type SubjectMatch struct {
	Mode       string       `json:"mode"`
	AnchorFrom string       `json:"anchorFrom"`
	AnchorTo   string       `json:"anchorTo"`
	From       VersionBound `json:"from"`
	To         VersionBound `json:"to"`
}

type RequiredFact struct {
	Side      string `json:"side"`
	Component string `json:"component"`
	FactID    string `json:"factId"`
}

type Report struct {
	Schema         string `json:"schema"`
	Assessment     string `json:"assessment"`
	InputAuthority string `json:"inputAuthority"`
	RulesAuthority string `json:"rulesAuthority"`
	EvaluatedAt    string `json:"evaluatedAt"`
	InputDigest    string `json:"inputDigest"`
	RuleSetDigest  string `json:"ruleSetDigest"`
	// Policy fields bind the declared rule-source reference only; they
	// are not proof that an external policy authority approved this report.
	PolicyID             string   `json:"policyId"`
	PolicyDigest         string   `json:"policyDigest"`
	EngineContractDigest string   `json:"engineContractDigest"`
	RegistryDigest       string   `json:"registryDigest"`
	Claims               []Claim  `json:"claims"`
	Omissions            []string `json:"omissions"`
	// ScopeCompleteness is present only when the caller declared a component
	// scope and the rule document attested its own completeness. It is the
	// sole evidence under which Assessment may be anything but UNKNOWN.
	ScopeCompleteness *ScopeCompleteness `json:"scopeCompleteness,omitempty"`
	seal              *reportSeal
	digest            string
	// preRelease is set by Evaluate when a declared component version is a
	// pre-release. It is not part of the report document.
	preRelease bool
}
type reportSeal struct{}

// ScopeCompleteness enumerates, per declared component, which reviewed rules
// were evaluated and which were not. The not-evaluated list is the point: a
// completeness statement that cannot name what it skipped is not auditable.
type ScopeCompleteness struct {
	Declaration       string `json:"declaration"`
	CorpusAttestation string `json:"corpusAttestation"`
	ContractDigest    string `json:"contractDigest"`
	RuleSetRevision   string `json:"ruleSetRevision"`
	Resolved          bool   `json:"resolved"`
	UnresolvedReason  string `json:"unresolvedReason,omitempty"`
	OutOfScopeRules   int    `json:"outOfScopeRules"`
	// NoticeRules counts the notice_one_way rules of the document. They are
	// verdict-neutral and never enter the applicable set; the field is
	// absent when zero, so every scope block without one serializes exactly
	// as before notices existed.
	NoticeRules int `json:"noticeRules,omitempty"`
	// LeadRules counts the lead rules of the document, which are
	// verdict-neutral in the same way; absent when zero.
	LeadRules  int              `json:"leadRules,omitempty"`
	Components []ComponentScope `json:"components"`
}

type ComponentScope struct {
	Component string `json:"component"`
	// Chart is present only when the component is declared as a chart hop
	// (chart.go), so From and To are chart versions and never read as
	// application versions; absent otherwise.
	Chart            *ChartRef          `json:"chart,omitempty"`
	From             string             `json:"from"`
	To               string             `json:"to"`
	CorpusAttested   bool               `json:"corpusAttested"`
	EvaluatedRuleIDs []string           `json:"evaluatedRuleIds"`
	NotEvaluated     []NotEvaluatedRule `json:"notEvaluated"`
}

// NotEvaluatedRule records one reviewed rule that produced no verdict for this
// component. NOT_APPLICABLE always rests on a declared version or declared
// fact value that excludes the rule; UNDETERMINED means the engine could not
// establish applicability or could not evaluate an applicable rule, and it
// always forces the aggregate back to UNKNOWN.
type NotEvaluatedRule struct {
	RuleID        string `json:"ruleId"`
	Applicability string `json:"applicability"`
	ReasonCode    string `json:"reasonCode"`
}

func engineContractDigest() string {
	return digestBytes([]byte(EngineVersion + "\n" + InputSchema + "\n" + RulesSchema + "\n" + ReportSchema + "\n" + InputAuthority + "\n" + RulesAuthority + "\nappliesWhen\ncomparison:eq\ncomparison:gte\ncomparison:lte\ncomparison:lt\nforbid_predicate_value\nrequire_component_version\nrequire_intermediate_version\nforbid_target_version"))
}

// engineContractDigestRanged identifies the contract under which a rule
// document with ranges is evaluated. It is a separate identity rather than a
// replacement: a report over an exact-only document keeps the original digest
// and replays byte-identically on this binary.
func engineContractDigestRanged() string {
	return digestBytes([]byte(EngineVersion + "\n" + InputSchema + "\n" + RulesSchemaRanged + "\n" + ReportSchema + "\n" + InputAuthority + "\n" + RulesAuthority + "\nappliesWhen\ncomparison:eq\ncomparison:gte\ncomparison:lte\ncomparison:lt\nforbid_predicate_value\nrequire_component_version\nrequire_intermediate_version\nforbid_target_version\nsubject:exact\nsubject:range\nclaim:subjectMatch\n" + rangeWidthPolicy + "\n" + rangeBoundaryPolicy + "\n" + basisVocabulary()))
}

// EngineContractDigest exposes the immutable scalar contract identity without
// exposing mutable parser or registry state. It is the identity of the
// exact-only contract.
func EngineContractDigest() string { return engineContractDigest() }

// EngineContractDigestRanged exposes the contract identity for rule documents
// that carry reviewed version ranges.
func EngineContractDigestRanged() string { return engineContractDigestRanged() }

func (r RuleSet) engineDigest() string {
	if r.kubernetesWindow {
		return engineContractDigestKubernetesWindow()
	}
	if r.boundaryCovered {
		return engineContractDigestBoundaryCovered()
	}
	if r.chartRanged {
		return engineContractDigestChartRanged()
	}
	if r.chartNotice {
		return engineContractDigestChartNotice()
	}
	if r.chart {
		return engineContractDigestChart()
	}
	if r.crossing {
		return engineContractDigestCrossing()
	}
	if r.severity {
		return engineContractDigestSeverity()
	}
	if r.basis {
		return engineContractDigestBasis()
	}
	if r.notice {
		return engineContractDigestNotice()
	}
	if r.setOperator {
		return engineContractDigestSet()
	}
	if r.ranged {
		return engineContractDigestRanged()
	}
	return engineContractDigest()
}

// scopeContractDigest binds the scope-completeness vocabulary separately from
// engineContractDigest, so reports that do not use scope keep byte-identical
// identity while reports that do carry the contract they depend on.
func scopeContractDigest() string {
	return digestBytes([]byte(ScopeContractVersion + "\n" + ScopeDeclaration + "\n" + CorpusAttestation + "\n" + AssessmentUnknown + "\n" + AssessmentBlocked + "\n" + AssessmentScopeCompletePass + "\n" + ApplicabilityApplicable + "\n" + ApplicabilityNotApplicable + "\n" + ApplicabilityUndetermined + "\n" + omissionWholeUpgradeScoped))
}

// ScopeContractDigest exposes the scope-completeness contract identity.
func ScopeContractDigest() string { return scopeContractDigest() }

// scopeContractDigestRanged adds the anchor-review condition to the v1
// vocabulary. It is used only with the ranged engine contract.
func scopeContractDigestRanged() string {
	return digestBytes([]byte(ScopeContractVersionRanged + "\n" + ScopeDeclaration + "\n" + CorpusAttestation + "\n" + AssessmentUnknown + "\n" + AssessmentBlocked + "\n" + AssessmentScopeCompletePass + "\n" + ApplicabilityApplicable + "\n" + ApplicabilityNotApplicable + "\n" + ApplicabilityUndetermined + "\n" + omissionWholeUpgradeScoped + "\n" + unresolvedTransitionNotAnchor + "\n" + rangeBoundaryPolicy))
}

// ScopeContractDigestRanged exposes the ranged scope-completeness identity.
func ScopeContractDigestRanged() string { return scopeContractDigestRanged() }

// scopeDigestFor returns the scope contract that pairs with an engine
// contract, or "" for an unknown engine contract.
func scopeDigestFor(engineDigest string) string {
	switch engineDigest {
	case engineContractDigest():
		return scopeContractDigest()
	case engineContractDigestRanged(), engineContractDigestSet():
		// The set contract admits ranges, so it pairs with the scope
		// contract that carries the anchor-review condition.
		return scopeContractDigestRanged()
	case engineContractDigestNotice():
		return scopeContractDigestNotice()
	case engineContractDigestBasis():
		return scopeContractDigestBasis()
	case engineContractDigestSeverity():
		return scopeContractDigestSeverity()
	case engineContractDigestCrossing():
		return scopeContractDigestCrossing()
	case engineContractDigestChart():
		return scopeContractDigestChart()
	case engineContractDigestChartNotice():
		return scopeContractDigestChartNotice()
	case engineContractDigestChartRanged():
		return scopeContractDigestChartRanged()
	case engineContractDigestBoundaryCovered():
		return scopeContractDigestBoundaryCovered()
	case engineContractDigestKubernetesWindow():
		return scopeContractDigestKubernetesWindow()
	}
	return ""
}

func digestJSON(value any) string { raw, _ := json.Marshal(value); return digestBytes(raw) }
func digestBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseUTC parses a timestamp in the one form the engine accepts: RFC 3339
// in UTC with a "Z" suffix and no fractional seconds.
func ParseUTC(value string) (time.Time, error) { return parseUTC(value) }

// ValidID reports whether value is a valid rule or source id.
func ValidID(value string) bool { return idRE.MatchString(value) }

// ValidComponent reports whether value is a valid component package URL.
func ValidComponent(value string) bool { return componentRE.MatchString(value) }

func parseUTC(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil || parsed.Location() != time.UTC || parsed.Format(time.RFC3339) != value {
		return time.Time{}, ErrInvalid
	}
	return parsed, nil
}

func contains(values []string, wanted string) bool {
	return sort.SearchStrings(values, wanted) < len(values) && values[sort.SearchStrings(values, wanted)] == wanted
}
func publicText(value string) bool {
	if value == "" || len(value) > maxStringBytes {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

// numericVersion is major, minor, patch and a pre-release rank. A release
// has the highest rank, so X.Y.Z-alpha.N < X.Y.Z-beta.N < X.Y.Z-rc.N < X.Y.Z
// (SemVer 2.0). Only parseAnyVersion yields a lower rank.
type numericVersion [4]uint32

const releaseRank = ^uint32(0)

// kubernetesComponent is the only component that takes a pre-release version.
const kubernetesComponent = "pkg:github/kubernetes/kubernetes"

// AcceptsPreRelease reports whether a component may be given a pre-release
// version X.Y.0-(alpha|beta|rc).N. Only Kubernetes is; every other component
// stays strict X.Y.Z.
func AcceptsPreRelease(component string) bool { return component == kubernetesComponent }

// PreRelease reports whether version is a Kubernetes pre-release
// X.Y.0-(alpha|beta|rc).N.
func PreRelease(version string) bool {
	_, ok := k8sversion.ParsePreRelease(version)
	return ok
}

// LineFloor maps a pre-release to the first release of its own line:
// 1.38.0-alpha.2 -> 1.38.0. Any other string is returned unchanged. Rule
// ranges and crossings read a pre-release as inside its own line, not in the
// line below it where its ordering alone would put it.
func LineFloor(version string) string {
	if pre, ok := k8sversion.ParsePreRelease(version); ok {
		return pre.Line() + ".0"
	}
	return version
}

// validSideVersion is the version grammar of an input side: X.Y.Z, and for
// a component that accepts one, a pre-release.
func validSideVersion(component, version string) bool {
	return validVersion(version) || AcceptsPreRelease(component) && PreRelease(version)
}

// validAnchorVersion is the grammar of the declared pair a claim disclosure
// holds: X.Y.Z, or a pre-release the input side accepted.
func validAnchorVersion(version string) bool { return validVersion(version) || PreRelease(version) }

func parseVersion(value string) (numericVersion, bool) {
	if !versionRE.MatchString(value) {
		return numericVersion{}, false
	}
	parts := strings.Split(value, ".")
	var parsed numericVersion
	for index, part := range parts {
		number, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return numericVersion{}, false
		}
		parsed[index] = uint32(number)
	}
	parsed[3] = releaseRank
	return parsed, true
}

// parseAnyVersion reads X.Y.Z or a Kubernetes pre-release. Rule data is
// validated with parseVersion, which refuses a pre-release.
func parseAnyVersion(value string) (numericVersion, bool) {
	if parsed, ok := parseVersion(value); ok {
		return parsed, true
	}
	pre, ok := k8sversion.ParsePreRelease(value)
	if !ok {
		return numericVersion{}, false
	}
	var stage uint32
	switch pre.Pre {
	case k8sversion.StageAlpha:
		stage = 1
	case k8sversion.StageBeta:
		stage = 2
	case k8sversion.StageRC:
		stage = 3
	default:
		return numericVersion{}, false
	}
	return numericVersion{uint32(pre.Major), uint32(pre.Minor), uint32(pre.Patch), stage<<24 | uint32(pre.PreN)}, true
}

func validVersion(value string) bool { _, ok := parseVersion(value); return ok }

func compareVersions(left, right string) (int, bool) {
	leftVersion, ok := parseAnyVersion(left)
	if !ok {
		return 0, false
	}
	rightVersion, ok := parseAnyVersion(right)
	if !ok {
		return 0, false
	}
	for index := range leftVersion {
		if leftVersion[index] < rightVersion[index] {
			return -1, true
		}
		if leftVersion[index] > rightVersion[index] {
			return 1, true
		}
	}
	return 0, true
}

// HasPreReleaseInput reports that a claim of the report was decided on a
// pre-release version: the declared pair a range or crossing disclosure holds,
// or the component scope. A route that cannot label a pre-release must not
// pass such a report.
func (r Report) HasPreReleaseInput() bool {
	if r.preRelease {
		return true
	}
	for _, claim := range r.Claims {
		if m := claim.SubjectMatch; m != nil && (PreRelease(m.AnchorFrom) || PreRelease(m.AnchorTo)) {
			return true
		}
		if m := claim.CrossingMatch; m != nil && (PreRelease(m.AnchorFrom) || PreRelease(m.AnchorTo)) {
			return true
		}
	}
	if r.ScopeCompleteness != nil {
		for _, c := range r.ScopeCompleteness.Components {
			if PreRelease(c.From) || PreRelease(c.To) {
				return true
			}
		}
	}
	return false
}

// EvidenceBasisLine is the one-line human statement of how the claim's rule
// was produced and, for a basis that limits it, what the rule may decide.
// It is presentation only. An absent basis means a maintainer reviewed the
// rule.
func (c Claim) EvidenceBasisLine() string {
	switch EffectiveBasis(c.EvidenceBasis) {
	case BasisMechanical:
		if c.EvidenceExtractor != nil {
			return fmt.Sprintf("evidence basis: derived from source by %s v%s", c.EvidenceExtractor.ID, c.EvidenceExtractor.Version)
		}
	case BasisEmpirical:
		return "evidence basis: reproduced with upstream artifacts; may block or pass"
	case BasisConsensus:
		return "evidence basis: two independent model readings, citations verified; may block, never passes"
	case BasisLead:
		return "evidence basis: one unverified model reading; never blocks or passes"
	}
	return "evidence basis: reviewed by maintainer"
}
