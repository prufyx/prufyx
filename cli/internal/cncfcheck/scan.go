// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"sort"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// ScanKnowledge is one admitted snapshot of the embedded knowledge, loaded
// once for a whole scan: every hop, attestation and path-policy lookup of the
// scan reads the same pack, and nothing is assembled twice. It is read-only.
type ScanKnowledge struct {
	b     bundle
	rules map[string][]ScanRule
	// selected is nil for the embedded knowledge, whose bundle b serves
	// every project. For knowledge selected from a verified store it holds
	// the bundle of each opened project, and b carries only the compiled
	// catalog and registry, never a rule, a line review or a policy.
	selected map[string]bundle
	// deferred counts, per project of the store, the rules this build did
	// not evaluate (forwardcompat.go).
	deferred   map[string]int
	unreadable map[string]bool
}

// DeferredRules is the number of rules of project that this build cannot
// evaluate; the project has no scan rule while it is not zero.
func (k *ScanKnowledge) DeferredRules(project string) int { return k.deferred[project] }

func (k *ScanKnowledge) UnreadableTarget(project string) bool { return k.unreadable[project] }

// RuleDependency is the component version a require_component_version rule
// reads: the side and the component the version is read from, the comparison
// and the version it is held against, each as the pack writes it.
type RuleDependency struct {
	Side       string
	Component  string
	Comparison string
	Version    string
}

// ScanRule is the selection view of one admitted rule: its scope for line
// attestations (id, subject component, line, fact families, reviewed
// transition), the facts it reads, whether it is a notice (one-way or set
// notice), its rule-provided description and its next action. Operator and
// DependencyBound expose its operator and the component version a
// require_component_version rule reads.
type ScanRule struct {
	Project string
	Scope   lineattest.RuleScope
	Facts   []string
	// Notice is set for every verdict-neutral notice operator; SetNotice
	// only for the set notices, which are never a one-way change.
	Notice    bool
	SetNotice bool
	// Basis is the rule's effective evidence basis.
	Basis string
	// Severity is "unsupported" for a support-range rule, else empty.
	Severity    string
	Description string
	NextAction  string
	// Chart is the chart identity of a chart rule's subject; nil for a rule
	// about application versions.
	Chart *constraintengine.ChartRef
	// SetFact and SetMembers are the fact and members of the rule's set
	// condition; empty when it has none.
	SetFact    string
	SetMembers []string
	// Intermediate is the mandatory intermediate version of a
	// require_intermediate_version rule; empty for every other operator.
	Intermediate string
	// operator is the rule's operator as the pack writes it; dependency is
	// the component version a require_component_version rule reads, nil for
	// every other rule and for a rule that holds none. Both are read only
	// through Operator and DependencyBound.
	operator   string
	dependency *RuleDependency
}

// NewScanRule reads the selection view of one raw rule. It does not
// validate the rule: only admitted rules reach a scan.
func NewScanRule(project, description string, raw json.RawMessage) (ScanRule, error) {
	scope, err := lineattest.ScopeOf(raw)
	if err != nil {
		return ScanRule{}, ErrIntegrity
	}
	var shape ruleShape
	var action struct {
		NextAction string `json:"nextAction"`
		Severity   string `json:"severity"`
		// Intermediate is read with the same strict decoding as the engine's
		// rule type: a string, empty when absent.
		Intermediate string `json:"intermediate"`
		Evidence     struct {
			Basis string `json:"basis"`
		} `json:"evidence"`
		SetCondition *struct {
			FactID  string   `json:"factId"`
			Members []string `json:"members"`
		} `json:"setCondition"`
		// Dependency is the component version a require_component_version
		// rule reads, as the pack writes it; nil when the rule holds none.
		Dependency *struct {
			Side       string `json:"side"`
			Component  string `json:"component"`
			Comparison string `json:"comparison"`
			Version    string `json:"version"`
		} `json:"dependency"`
	}
	if json.Unmarshal(raw, &shape) != nil || json.Unmarshal(raw, &action) != nil {
		return ScanRule{}, ErrIntegrity
	}
	// Every notice operator (one-way and set notices); a lead is told by
	// its basis.
	notice := constraintengine.IsNoticeOperator(shape.Operator)
	rule := ScanRule{Project: project, Scope: scope, Notice: notice, SetNotice: constraintengine.IsSetNoticeOperator(shape.Operator), Basis: constraintengine.EffectiveBasis(action.Evidence.Basis), Severity: action.Severity, Description: description, NextAction: action.NextAction, operator: shape.Operator}
	if shape.Operator == "require_intermediate_version" {
		rule.Intermediate = action.Intermediate
	}
	if shape.Operator == "require_component_version" && action.Dependency != nil {
		rule.dependency = &RuleDependency{Side: action.Dependency.Side, Component: action.Dependency.Component, Comparison: action.Dependency.Comparison, Version: action.Dependency.Version}
	}
	for _, condition := range shape.conditions() {
		rule.Facts = append(rule.Facts, condition.FactID)
	}
	sort.Strings(rule.Facts)
	subject, err := constraintengine.RuleTransitionOf(raw)
	if err != nil {
		return ScanRule{}, ErrIntegrity
	}
	if subject.Chart != nil {
		chart := *subject.Chart
		rule.Chart = &chart
	}
	if action.SetCondition != nil {
		rule.SetFact = action.SetCondition.FactID
		rule.SetMembers = append([]string{}, action.SetCondition.Members...)
	}
	return rule, nil
}

// Operator is the rule's operator as the pack writes it; empty for a zero
// ScanRule.
func (r ScanRule) Operator() string { return r.operator }

// DependencyBound is the component version a require_component_version rule
// reads, and true; false for every other operator and for a zero ScanRule.
// The value is a copy of what the admitted rule holds.
func (r ScanRule) DependencyBound() (RuleDependency, bool) {
	if r.dependency == nil {
		return RuleDependency{}, false
	}
	return *r.dependency, true
}

// LoadScanKnowledge admits the embedded knowledge exactly as every check
// does and indexes its rules by project.
func LoadScanKnowledge() (*ScanKnowledge, error) {
	b, err := load()
	if err != nil {
		return nil, err
	}
	return newScanKnowledge(b)
}

func newScanKnowledge(b bundle) (*ScanKnowledge, error) {
	k := &ScanKnowledge{b: b, rules: map[string][]ScanRule{}}
	for _, entry := range b.pack.Entries {
		rule, err := NewScanRule(entry.Project, entry.Description, entry.Rule)
		if err != nil {
			return nil, err
		}
		k.rules[entry.Project] = append(k.rules[entry.Project], rule)
	}
	for project := range k.rules {
		rules := k.rules[project]
		sort.Slice(rules, func(i, j int) bool { return rules[i].Scope.ID < rules[j].Scope.ID })
	}
	return k, nil
}

// Origin is where the knowledge came from: "embedded", or
// "external_signed_local" for knowledge selected from a verified store.
func (k *ScanKnowledge) Origin() string {
	if k.selected != nil {
		return "external_signed_local"
	}
	return "embedded"
}

// Revision is the pack revision.
func (k *ScanKnowledge) Revision() string { return k.b.pack.Revision }

// PackDigest is the digest of the pack bytes.
func (k *ScanKnowledge) PackDigest() string { return k.b.packDigest }

// Projects lists every catalog project slug in order.
func (k *ScanKnowledge) Projects() []string { return catalogProjects(k.b) }

// Component returns the subject component of a catalog project, or of a
// community project the knowledge holds data for (a rule or a record).
// A community project without data is not known: every route answers for it
// as it did before the community knowledge step.
func (k *ScanKnowledge) Component(slug string) (string, bool) {
	if k.b.isCommunity(slug) {
		if !k.communityHasData(slug) {
			return "", false
		}
		return k.b.communityComponent(slug)
	}
	return catalogComponent(k.b, slug)
}

// communityHasData reports whether this snapshot holds knowledge for a
// community project: for the embedded knowledge, a rule or a record in the
// pack; for knowledge selected from a store, a project target that holds
// one.
func (k *ScanKnowledge) communityHasData(slug string) bool {
	b, ok := k.bundleFor(slug)
	return ok && b.communityHasData(slug)
}

// Catalog is the catalog of a project the snapshot knows: CatalogCommunity
// for a community project with data, "" for a CNCF landscape project and for
// any slug that is not known.
func (k *ScanKnowledge) Catalog(slug string) string {
	if k.b.isCommunity(slug) && k.communityHasData(slug) {
		return CatalogCommunity
	}
	return ""
}

func catalogProjects(b bundle) []string {
	out := make([]string, 0, len(b.landscape.Projects))
	for _, project := range b.landscape.Projects {
		out = append(out, project.Slug)
	}
	return out
}

func catalogComponent(b bundle, slug string) (string, bool) {
	if !b.hasProject(slug) {
		return "", false
	}
	for _, project := range b.landscape.Projects {
		if project.Slug == slug {
			component := subjectComponent(project.Slug, project.RepositoryURL)
			return component, component != ""
		}
	}
	return "", false
}

// Rules lists the project's rules in rule-id order.
func (k *ScanKnowledge) Rules(project string) []ScanRule {
	rules := k.rules[project]
	out := make([]ScanRule, len(rules))
	copy(out, rules)
	return out
}

// CheckFacts is CheckFacts over this snapshot.
func (k *ScanKnowledge) CheckFacts(project string, facts []string, inputRaw []byte, now time.Time) (Report, error) {
	b, ok := k.bundleFor(project)
	if !ok {
		return Report{}, ErrIntegrity
	}
	return b.checkFacts(project, facts, inputRaw, now)
}

// CheckFactsWithPolicy is Checker.CheckFacts under policy, over this
// snapshot.
func (k *ScanKnowledge) CheckFactsWithPolicy(policy TrustPolicy, project string, facts []string, inputRaw []byte, now time.Time) (Report, error) {
	b, ok := k.bundleFor(project)
	if !ok {
		return Report{}, ErrIntegrity
	}
	b.policy = policy
	return b.checkFacts(project, facts, inputRaw, now)
}

// AttestationsFor is AttestationsFor over this snapshot, with the same
// contract: only a current attestation may be relied on.
func (k *ScanKnowledge) AttestationsFor(component, line, family string, now time.Time) []lineattest.Status {
	b, ok := k.bundleForComponent(component)
	if !ok {
		return nil
	}
	return b.attestations.AttestationsFor(component, line, family, now)
}

// PathPolicyFor is PathPolicyFor over this snapshot, with the same contract:
// only Status.Policy may be used to plan.
func (k *ScanKnowledge) PathPolicyFor(component string, now time.Time) upgradepath.Status {
	b, ok := k.bundleForComponent(component)
	if !ok {
		return upgradepath.Status{}
	}
	return b.pathPolicyFor(component, now)
}
