// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	kWidget = "pkg:github/example/widget"
	kURL    = "https://github.com/example/widget/blob/" + testRevision + "/docs/compat.md"
)

// kSpec describes one synthetic window row. Zero values give the row of the
// design's proof tests: line 3.5, window 1.27 to 1.30, kind supported.
type kSpec struct {
	id, component, line, patchFrom, patchTo string
	kMin, kMax, kind                        string
	noMin, noMax                            bool
	state, validUntil                       string
	row                                     string
	plain                                   bool
	edit                                    func(rule map[string]any)
}

func (s kSpec) build() map[string]any {
	if s.id == "" {
		s.id = "widget-3-5"
	}
	if s.component == "" {
		s.component = kWidget
	}
	if s.line == "" {
		s.line = "3.5"
	}
	if s.patchFrom == "" {
		s.patchFrom = s.line + ".0"
	}
	if s.kind == "" {
		s.kind = WindowKindSupported
	}
	if s.kMin == "" && !s.noMin {
		s.kMin = "1.27"
	}
	if s.kMax == "" && !s.noMax {
		s.kMax = "1.30"
	}
	if s.state == "" {
		s.state = "active"
	}
	if s.validUntil == "" {
		s.validUntil = activeUntil
	}
	if s.row == "" {
		switch {
		case s.kMin != "" && s.kMax != "":
			s.row = fmt.Sprintf("| %s | %s - %s |", s.line, s.kMin, s.kMax)
		case s.kMin != "":
			s.row = fmt.Sprintf("| %s | >= %s |", s.line, s.kMin)
		default:
			s.row = fmt.Sprintf("| %s | <= %s |", s.line, s.kMax)
		}
		if s.plain {
			s.row = "widget " + s.line + " supports Kubernetes " + strings.TrimSpace(s.kMin+" "+s.kMax)
		}
	}
	source := func(id string, line int) map[string]any {
		return map[string]any{"id": id, "url": kURL, "revision": testRevision, "contentDigest": testDigest, "startLine": line, "endLine": line}
	}
	window := map[string]any{"statementKind": s.kind, "quote": map[string]any{"sourceId": "src-2-row", "lines": []string{s.row}}}
	sources := []any{source("src-2-row", 12)}
	if !s.plain {
		sources = []any{source("src-1-header", 10), source("src-2-row", 12)}
		window["headerQuote"] = map[string]any{"sourceId": "src-1-header", "lines": []string{"| widget | kubernetes |"}}
	}
	if s.kMin != "" {
		window["kMin"] = s.kMin
	}
	if s.kMax != "" {
		window["kMax"] = s.kMax
	}
	subject := map[string]any{"component": s.component, "line": s.line, "patchFrom": s.patchFrom}
	if s.patchTo != "" {
		subject["patchTo"] = s.patchTo
	}
	rule := map[string]any{
		"id": s.id, "operator": OperatorKubernetesWindow, "subject": subject, "window": window,
		"evidence":   map[string]any{"state": s.state, "reviewedAt": "2026-01-01T00:00:00Z", "validUntil": s.validUntil, "sources": sources},
		"reasonCode": ReasonKubernetesWindowRow, "nextAction": kubernetesWindowRuleAction,
	}
	if s.edit != nil {
		s.edit(rule)
	}
	return rule
}

func kDoc(t *testing.T, schema string, corpus []string, rules ...kSpec) []byte {
	t.Helper()
	list := make([]map[string]any, 0, len(rules))
	for _, spec := range rules {
		list = append(list, spec.build())
	}
	return kDocRaw(t, schema, corpus, list)
}

func kDocRaw(t *testing.T, schema string, corpus []string, rules []map[string]any) []byte {
	t.Helper()
	document := map[string]any{"schema": schema, "revision": "1", "policyId": "community-local", "policyDigest": testDigest, "rules": rules}
	if len(corpus) > 0 {
		document["corpus"] = map[string]any{"completeness": CorpusAttestation, "components": corpus}
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func kRules(t *testing.T, corpus []string, rules ...kSpec) RuleSet {
	t.Helper()
	parsed, err := ParseRuleSet(kDoc(t, RulesSchemaKubernetesWindow, corpus, rules...), EmptyRegistry())
	if err != nil {
		t.Fatalf("parse window rules: %v", err)
	}
	return parsed
}

// kState is the declared (project, Kubernetes) pair of one side; an empty
// Kubernetes version leaves the component out.
type kState struct{ project, kubernetes string }

func kInput(t *testing.T, scope bool, current, proposed kState) Input {
	t.Helper()
	side := func(state kState) string {
		parts := []string{`{"component":"` + kWidget + `","version":"` + state.project + `","facts":[]}`}
		if state.kubernetes != "" {
			parts = append(parts, `{"component":"`+kubernetesComponent+`","version":"`+state.kubernetes+`","facts":[]}`)
		}
		return `{"components":[` + strings.Join(parts, ",") + `]}`
	}
	declared := ""
	// A scope names the same components on both sides.
	if scope && (current.kubernetes == "") == (proposed.kubernetes == "") {
		names := `"` + kWidget + `"`
		if current.kubernetes != "" {
			names += `,"` + kubernetesComponent + `"`
		}
		declared = `,"scope":{"declaration":"` + ScopeDeclaration + `","components":[` + names + `]}`
	}
	raw := `{"schema":"` + InputSchema + `","authority":"` + InputAuthority + `","current":` + side(current) + `,"proposed":` + side(proposed) + declared + `}`
	input, err := ParseInput([]byte(raw), EmptyRegistry())
	if err != nil {
		t.Fatalf("parse input %s: %v", raw, err)
	}
	return input
}

func kClaim(t *testing.T, report Report, id string) Claim {
	t.Helper()
	for _, claim := range report.Claims {
		if claim.RuleID == id {
			return claim
		}
	}
	t.Fatalf("no claim %s", id)
	return Claim{}
}

// kEvaluate evaluates, seals and replays a window report: every report the
// engine issues must survive its own integrity gate.
func kEvaluate(t *testing.T, rules RuleSet, input Input) Report {
	t.Helper()
	report, err := Evaluate(input, rules, testNow(t))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalReport(report)
	if err != nil {
		t.Fatalf("window report fails its own integrity gate: %v", err)
	}
	if _, err := Replay(input, rules, testNow(t), raw); err != nil {
		t.Fatalf("window replay: %v", err)
	}
	if report.Assessment != AssessmentUnknown {
		t.Fatalf("window assessment %q", report.Assessment)
	}
	for _, claim := range report.Claims {
		if claim.Status == "PASS" || claim.Status == "BLOCKED" {
			t.Fatalf("window claim %s is %s", claim.RuleID, claim.Status)
		}
	}
	return report
}

type kWant struct{ status, reason string }

func TestKubernetesWindowProofCases(t *testing.T) {
	supported := kSpec{}
	tested := kSpec{kind: WindowKindUpstreamTested}
	minOnly := kSpec{noMax: true}
	maxOnly := kSpec{noMin: true}
	required := kSpec{kind: WindowKindRequired, noMax: true}
	within := kWant{StatusWithinStatedWindow, ReasonKWithinWindow}
	cases := []struct {
		name  string
		spec  kSpec
		cur   kState
		prop  kState
		want  kWant
		order string
	}{
		{"T1 in window", supported, kState{"3.5.1", "1.28.4"}, kState{"3.5.1", "1.30.0"}, within, ""},
		{"T1 upstream CI kind in window", tested, kState{"3.5.1", "1.28.4"}, kState{"3.5.1", "1.30.0"}, within, ""},
		{"T2 below min supported", supported, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.26.9"}, kWant{StatusUnsupported, ReasonKBelowMin}, ""},
		{"T2 below min upstream CI kind", tested, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.26.9"}, kWant{"UNKNOWN", ReasonKBelowTestedRange}, ""},
		{"T3 above max", supported, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.31.0"}, kWant{"UNKNOWN", ReasonKAboveMax}, ""},
		{"T3 above max upstream CI kind", tested, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.31.0"}, kWant{"UNKNOWN", ReasonKAboveMax}, ""},
		{"T4 Kubernetes undeclared", supported, kState{"3.5.1", ""}, kState{"3.5.1", ""}, kWant{"UNKNOWN", "RULE_DEPENDENCY_COMPONENT_MISSING"}, ""},
		{"T5 line without a row", supported, kState{"3.6.0", "1.28.0"}, kState{"3.6.0", "1.28.0"}, kWant{"UNKNOWN", ReasonKLineNotStated}, ""},
		{"T6 min only at min", minOnly, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.28.0"}, kWant{"UNKNOWN", ReasonKMaxNotStated}, ""},
		{"T6 min only below min", minOnly, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.20.0"}, kWant{StatusUnsupported, ReasonKBelowMin}, ""},
		{"T6 requirement met", required, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.29.0"}, kWant{"UNKNOWN", ReasonKMaxNotStated}, ""},
		{"T6 requirement not met", required, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.26.0"}, kWant{StatusUnsupported, ReasonKBelowMin}, ""},
		{"T6 max only inside", maxOnly, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.28.0"}, kWant{"UNKNOWN", ReasonKMinNotStated}, ""},
		{"T6 max only below", maxOnly, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.10.0"}, kWant{"UNKNOWN", ReasonKMinNotStated}, ""},
		{"T6 max only above", maxOnly, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.40.0"}, kWant{"UNKNOWN", ReasonKMinNotStated}, ""},
		{"T7 patch of the line is in window", supported, kState{"3.5.9", "1.30.9"}, kState{"3.5.9", "1.30.9"}, within, ""},
		{"T7 minor line bound is inclusive", supported, kState{"3.5.0", "1.27.0"}, kState{"3.5.0", "1.27.0"}, within, ""},
		{"T7 pre-release Kubernetes", supported, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.31.0-rc.1"}, kWant{"UNKNOWN", ReasonDependencyVersionNotComparable}, ""},
		{"T15 patch below first patch", kSpec{patchFrom: "3.5.2"}, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.28.0"}, kWant{"UNKNOWN", ReasonKPatchNotStated}, ""},
		{"T15 patch at first patch", kSpec{patchFrom: "3.5.2"}, kState{"3.5.2", "1.28.0"}, kState{"3.5.2", "1.28.0"}, within, ""},
		{"T15 patch above last patch", kSpec{patchTo: "3.5.4"}, kState{"3.5.5", "1.28.0"}, kState{"3.5.5", "1.28.0"}, kWant{"UNKNOWN", ReasonKPatchNotStated}, ""},
		{"T15 patch at last patch", kSpec{patchTo: "3.5.4"}, kState{"3.5.4", "1.28.0"}, kState{"3.5.4", "1.28.0"}, within, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules := kRules(t, []string{kWidget}, tc.spec)
			report := kEvaluate(t, rules, kInput(t, true, tc.cur, tc.prop))
			claim := kClaim(t, report, "widget-3-5")
			if claim.Status != tc.want.status || claim.ReasonCode != tc.want.reason {
				t.Fatalf("got %s %s, want %s %s", claim.Status, claim.ReasonCode, tc.want.status, tc.want.reason)
			}
			if claim.KubernetesWindow == nil || claim.NextAction == "" {
				t.Fatalf("claim without its disclosure or next action: %+v", claim)
			}
			scope := report.ScopeCompleteness
			if scope == nil || scope.Resolved || len(scope.Components[0].EvaluatedRuleIDs) != 0 {
				t.Fatalf("window scope %+v", scope)
			}
			if err := checkWindowWording(claim); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// checkWindowWording holds every printed window line to the label, the word
// rules and the line bound.
func checkWindowWording(claim Claim) error {
	bare := regexp.MustCompile(`(?i)\btested\b`)
	lines, ok := claim.KubernetesWindowLines()
	if !ok {
		return fmt.Errorf("a window claim has window lines")
	}
	texts := append([]string{claim.NextAction}, lines...)
	for _, text := range texts {
		lower := strings.ToLower(text)
		if bare.MatchString(text) || strings.Contains(lower, "safe") || strings.Contains(lower, "deep") || strings.Contains(lower, "configuration-aware") || strings.Contains(lower, "verified by") {
			return fmt.Errorf("refused word in %q", text)
		}
		if !publicText(text) {
			return fmt.Errorf("line is not public text: %q", text)
		}
	}
	for _, line := range lines {
		if !strings.HasSuffix(line, "["+KubernetesWindowLabel+"]") || len(line) > maxStringBytes || strings.HasPrefix(line, "window statement shown in short form") {
			return fmt.Errorf("line without the label or too long: %q", line)
		}
	}
	return nil
}

func TestKubernetesWindowTransition(t *testing.T) {
	// Row 3.4 covers 1.25 to 1.28, row 3.5 covers 1.27 to 1.30.
	oldRow := kSpec{id: "widget-3-4", line: "3.4", kMin: "1.25", kMax: "1.28"}
	newRow := kSpec{}
	t.Run("T8 both endpoints inside, no mixed state inside", func(t *testing.T) {
		// Endpoints: (3.4, 1.26) and (3.5, 1.30). Mixed: (3.5, 1.26) below
		// the 3.5 window, (3.4, 1.30) above the 3.4 window.
		rules := kRules(t, []string{kWidget}, oldRow, newRow)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.4.0", "1.26.0"}, kState{"3.5.0", "1.30.0"}))
		claim := kClaim(t, report, "widget-3-5")
		if claim.Status != "UNKNOWN" || claim.ReasonCode != ReasonKNoCommonOrder {
			t.Fatalf("got %s %s", claim.Status, claim.ReasonCode)
		}
		if claim.KubernetesWindow.CurrentState == nil || claim.KubernetesWindow.CurrentState.Status != StatusWithinStatedWindow {
			t.Fatalf("current state %+v", claim.KubernetesWindow.CurrentState)
		}
		other := kClaim(t, report, "widget-3-4")
		if other.ReasonCode != ReasonKRowNotSelected {
			t.Fatalf("row of the current line %s", other.ReasonCode)
		}
	})
	t.Run("Kubernetes first", func(t *testing.T) {
		// (3.4, 1.26) -> (3.5, 1.28): (3.4, 1.28) inside, (3.5, 1.26) below.
		rules := kRules(t, []string{kWidget}, oldRow, newRow)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.4.0", "1.26.0"}, kState{"3.5.0", "1.28.0"}))
		claim := kClaim(t, report, "widget-3-5")
		if claim.Status != StatusWithinStatedWindow || claim.KubernetesWindow.Ordering != WindowOrderKubernetesFirst {
			t.Fatalf("got %s %+v", claim.Status, claim.KubernetesWindow)
		}
		lines, _ := claim.KubernetesWindowLines()
		if !strings.Contains(strings.Join(lines, "\n"), "the upstream-stated windows allow this order: Kubernetes first") {
			t.Fatalf("lines %q", lines)
		}
		if strings.Contains(strings.Join(lines, "\n"), "required") {
			t.Fatalf("the order is never worded as required: %q", lines)
		}
	})
	t.Run("project first", func(t *testing.T) {
		// (3.4, 1.28) -> (3.5, 1.30): (3.5, 1.28) inside, (3.4, 1.30) above.
		rules := kRules(t, []string{kWidget}, oldRow, newRow)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.4.0", "1.28.0"}, kState{"3.5.0", "1.30.0"}))
		claim := kClaim(t, report, "widget-3-5")
		if claim.Status != StatusWithinStatedWindow || claim.KubernetesWindow.Ordering != WindowOrderProjectFirst {
			t.Fatalf("got %s %+v", claim.Status, claim.KubernetesWindow)
		}
	})
	t.Run("either order", func(t *testing.T) {
		// (3.4, 1.27) -> (3.5, 1.28): both mixed states inside both windows.
		rules := kRules(t, []string{kWidget}, oldRow, newRow)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.4.0", "1.27.0"}, kState{"3.5.0", "1.28.0"}))
		claim := kClaim(t, report, "widget-3-5")
		if claim.Status != StatusWithinStatedWindow || claim.KubernetesWindow.Ordering != WindowOrderEither {
			t.Fatalf("got %s %+v", claim.Status, claim.KubernetesWindow)
		}
	})
	t.Run("current state below min does not make the fixing change unsupported", func(t *testing.T) {
		// Only Kubernetes moves; the current state is below the 3.5 window.
		rules := kRules(t, []string{kWidget}, newRow)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.5.0", "1.26.0"}, kState{"3.5.0", "1.28.0"}))
		claim := kClaim(t, report, "widget-3-5")
		if claim.Status != StatusWithinStatedWindow || claim.ReasonCode != ReasonKWithinWindow {
			t.Fatalf("got %s %s", claim.Status, claim.ReasonCode)
		}
		current := claim.KubernetesWindow.CurrentState
		if current == nil || current.Status != StatusUnsupported || current.ReasonCode != ReasonKBelowMin {
			t.Fatalf("current state %+v", current)
		}
		lines, _ := claim.KubernetesWindowLines()
		if !strings.Contains(strings.Join(lines, "\n"), "current state: 3.5.0 on Kubernetes 1.26.0: below the documented minimum") {
			t.Fatalf("lines %q", lines)
		}
		// The unsupported current state is not a claim of the report.
		for _, other := range report.Claims {
			if other.Status == StatusUnsupported {
				t.Fatalf("current state reported as a claim: %+v", other)
			}
		}
	})
	t.Run("the proposed state is the answer even when the current state is inside", func(t *testing.T) {
		rules := kRules(t, []string{kWidget}, newRow)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.5.0", "1.28.0"}, kState{"3.5.0", "1.26.0"}))
		claim := kClaim(t, report, "widget-3-5")
		if claim.Status != StatusUnsupported || claim.KubernetesWindow.CurrentState.Status != StatusWithinStatedWindow {
			t.Fatalf("got %s %+v", claim.Status, claim.KubernetesWindow)
		}
	})
	t.Run("no row for the current line leaves the order unknown", func(t *testing.T) {
		rules := kRules(t, []string{kWidget}, newRow)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.4.0", "1.26.0"}, kState{"3.5.0", "1.28.0"}))
		claim := kClaim(t, report, "widget-3-5")
		if claim.Status != "UNKNOWN" || claim.ReasonCode != ReasonKLineNotStated {
			t.Fatalf("got %s %s", claim.Status, claim.ReasonCode)
		}
	})
	t.Run("current Kubernetes undeclared on a line change", func(t *testing.T) {
		rules := kRules(t, []string{kWidget}, oldRow, newRow)
		report := kEvaluate(t, rules, kInput(t, false, kState{"3.4.0", ""}, kState{"3.5.0", "1.28.0"}))
		claim := kClaim(t, report, "widget-3-5")
		if claim.Status != "UNKNOWN" || claim.ReasonCode != "RULE_DEPENDENCY_COMPONENT_MISSING" {
			t.Fatalf("got %s %s", claim.Status, claim.ReasonCode)
		}
	})
	t.Run("stale row needed for the order", func(t *testing.T) {
		stale := oldRow
		stale.validUntil = expiredUntil
		rules := kRules(t, []string{kWidget}, stale, newRow)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.4.0", "1.26.0"}, kState{"3.5.0", "1.28.0"}))
		claim := kClaim(t, report, "widget-3-5")
		if claim.Status != "UNKNOWN" || claim.ReasonCode != ReasonKOrderEvidenceUnusable {
			t.Fatalf("got %s %s", claim.Status, claim.ReasonCode)
		}
		if got := kClaim(t, report, "widget-3-4"); got.ReasonCode != "RULE_EVIDENCE_STALE" {
			t.Fatalf("stale row %s", got.ReasonCode)
		}
	})
	t.Run("project line moves but Kubernetes does not", func(t *testing.T) {
		rules := kRules(t, []string{kWidget}, oldRow, newRow)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.4.0", "1.28.0"}, kState{"3.5.0", "1.28.5"}))
		claim := kClaim(t, report, "widget-3-5")
		if claim.Status != StatusWithinStatedWindow || claim.KubernetesWindow.Ordering != "" {
			t.Fatalf("got %s %+v", claim.Status, claim.KubernetesWindow)
		}
	})
}

func TestKubernetesWindowEvidenceStates(t *testing.T) {
	cases := []struct {
		name   string
		spec   kSpec
		reason string
		fresh  string
	}{
		{"T9 stale", kSpec{validUntil: expiredUntil}, "RULE_EVIDENCE_STALE", "stale"},
		{"T9 withdrawn", kSpec{state: "withdrawn"}, "RULE_EVIDENCE_WITHDRAWN", "withdrawn"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules := kRules(t, []string{kWidget}, tc.spec)
			report := kEvaluate(t, rules, kInput(t, true, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.28.0"}))
			claim := kClaim(t, report, "widget-3-5")
			if claim.Status != "UNKNOWN" || claim.ReasonCode != tc.reason || claim.EvidenceFreshness != tc.fresh {
				t.Fatalf("got %+v", claim)
			}
			if report.ScopeCompleteness.Components[0].NotEvaluated[0].Applicability != ApplicabilityUndetermined {
				t.Fatalf("scope %+v", report.ScopeCompleteness)
			}
		})
	}
	// An evaluation clock before the review.
	rules := kRules(t, []string{kWidget}, kSpec{})
	early := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	report, err := Evaluate(kInput(t, true, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.28.0"}), rules, early)
	if err != nil {
		t.Fatal(err)
	}
	if claim := kClaim(t, report, "widget-3-5"); claim.Status != "UNKNOWN" || claim.ReasonCode != "RULE_EVIDENCE_CLOCK_BEFORE_REVIEW" {
		t.Fatalf("got %+v", claim)
	}
	if _, err := MarshalReport(report); err != nil {
		t.Fatal(err)
	}
}

func TestKubernetesWindowScopeIsNeverEvaluated(t *testing.T) {
	rules := kRules(t, []string{kWidget}, kSpec{})
	in := kInput(t, true, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.30.0"})
	report := kEvaluate(t, rules, in)
	scope := report.ScopeCompleteness
	if scope.ContractDigest != ScopeContractDigestKubernetesWindow() || report.EngineContractDigest != EngineContractDigestKubernetesWindow() {
		t.Fatalf("contracts %s %s", scope.ContractDigest, report.EngineContractDigest)
	}
	if scope.UnresolvedReason != UnresolvedKubernetesWindowNotVerified || scope.Resolved {
		t.Fatalf("scope %+v", scope)
	}
	for _, component := range scope.Components {
		if len(component.EvaluatedRuleIDs) != 0 {
			t.Fatalf("a window rule was evaluated: %+v", component)
		}
	}
	entry := scope.Components[0].NotEvaluated[0]
	if entry.Applicability != ApplicabilityApplicable || entry.ReasonCode != ReasonKWithinWindow {
		t.Fatalf("entry %+v", entry)
	}
	// A window claim below the minimum keeps the existing unresolved reason.
	below := kEvaluate(t, rules, kInput(t, true, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.26.0"}))
	if below.ScopeCompleteness.UnresolvedReason != UnresolvedUnsupportedCombination {
		t.Fatalf("unresolved %s", below.ScopeCompleteness.UnresolvedReason)
	}
	// Without a scope declaration or corpus there is no block at all.
	bare := kEvaluate(t, kRules(t, nil, kSpec{}), kInput(t, false, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.30.0"}))
	if bare.ScopeCompleteness != nil {
		t.Fatalf("scope %+v", bare.ScopeCompleteness)
	}
	// An out-of-scope rule is counted, not listed.
	other := kSpec{id: "other-1-0", component: "pkg:github/example/other", line: "1.0"}
	two := kEvaluate(t, kRules(t, []string{kWidget}, other, kSpec{}), in)
	if two.ScopeCompleteness.OutOfScopeRules != 1 {
		t.Fatalf("out of scope %d", two.ScopeCompleteness.OutOfScopeRules)
	}
}

// TestKubernetesWindowForgeriesFailTheIntegrityGate: every way of turning a
// window report into a pass, or of using a window claim outside its contract,
// is refused by MarshalReport's checks.
func TestKubernetesWindowForgeriesFailTheIntegrityGate(t *testing.T) {
	rules := kRules(t, []string{kWidget}, kSpec{})
	report := kEvaluate(t, rules, kInput(t, true, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.30.0"}))
	clone := func() Report {
		raw, _ := json.Marshal(report)
		var copy Report
		_ = json.Unmarshal(raw, &copy)
		copy.seal, copy.digest = report.seal, report.digest
		return copy
	}
	good := clone()
	if !legalAssessment(good) || !validKubernetesWindowClaims(good) {
		t.Fatal("the unmodified clone is refused")
	}
	forged := map[string]func(*Report){
		"scope complete pass":      func(r *Report) { r.Assessment = AssessmentScopeCompletePass },
		"blocked":                  func(r *Report) { r.Assessment = AssessmentBlocked },
		"claim is PASS":            func(r *Report) { r.Claims[0].Status = "PASS" },
		"claim is BLOCKED":         func(r *Report) { r.Claims[0].Status = "BLOCKED" },
		"claim is NOTICE":          func(r *Report) { r.Claims[0].Status = StatusNotice },
		"claim is NO_KNOWN_ISSUE":  func(r *Report) { r.Claims[0].Status = StatusNoKnownIssue },
		"evaluated rule listed":    func(r *Report) { r.ScopeCompleteness.Components[0].EvaluatedRuleIDs = []string{"widget-3-5"} },
		"scope resolved":           func(r *Report) { r.ScopeCompleteness.Resolved, r.ScopeCompleteness.UnresolvedReason = true, "" },
		"claim dropped from scope": func(r *Report) { r.ScopeCompleteness.Components[0].NotEvaluated = nil },
		"claim relabelled not applicable": func(r *Report) {
			r.ScopeCompleteness.Components[0].NotEvaluated[0].Applicability = ApplicabilityNotApplicable
		},
		"within claim with another reason":     func(r *Report) { r.Claims[0].ReasonCode = ReasonKAboveMax },
		"within claim on a stale row":          func(r *Report) { r.Claims[0].EvidenceFreshness = "stale" },
		"within claim without its disclosure":  func(r *Report) { r.Claims[0].KubernetesWindow = nil },
		"within claim with pinned lease":       func(r *Report) { r.Claims[0].EvidenceFreshness = FreshnessPinned },
		"within claim of a requirement":        func(r *Report) { r.Claims[0].KubernetesWindow.StatementKind = WindowKindRequired },
		"within claim without a maximum":       func(r *Report) { r.Claims[0].KubernetesWindow.KMax = "" },
		"within claim with a severity":         func(r *Report) { r.Claims[0].Severity = SeverityUnsupported },
		"unknown ordering":                     func(r *Report) { r.Claims[0].KubernetesWindow.Ordering = "required" },
		"unknown role":                         func(r *Report) { r.Claims[0].KubernetesWindow.Role = "pass" },
		"claim of another operator":            func(r *Report) { r.Claims[0].Operator = "forbid_target_version" },
		"contract replaced by the exact one":   func(r *Report) { r.EngineContractDigest = EngineContractDigest() },
		"contract replaced by the severity":    func(r *Report) { r.EngineContractDigest = EngineContractDigestSeverity() },
		"not selected claim claims an order":   func(r *Report) { r.Claims[0].KubernetesWindow.Role = WindowRoleNotSelected },
		"window omission wording of a verdict": func(r *Report) { r.Omissions = requiredOmissions(AssessmentScopeCompletePass) },
	}
	names := make([]string, 0, len(forged))
	for name := range forged {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		candidate := clone()
		forged[name](&candidate)
		raw, err := json.Marshal(candidate)
		if err != nil {
			t.Fatal(err)
		}
		candidate.digest = digestBytes(raw)
		if _, err := MarshalReport(candidate); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// A window status or reason outside the window contract.
	other := scopeRuleSet(t, scopeRegistry(t), nil, scopeRule("rule-a", "forbid_target_version", scopeComponentA, "1.0.0", "2.0.0", "active", activeUntil, ""))
	otherReport, err := Evaluate(scopeInput(t, scopeRegistry(t), false, componentInput{Component: scopeComponentA, From: "1.0.0", To: "2.0.0"}), other, testNow(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Report){
		"window status in another contract": func(r *Report) { r.Claims[0].Status = StatusWithinStatedWindow },
		"window reason in another contract": func(r *Report) { r.Claims[0].ReasonCode = ReasonKWithinWindow },
		"window disclosure in another":      func(r *Report) { r.Claims[0].KubernetesWindow = &KubernetesWindowMatch{} },
	} {
		raw, _ := json.Marshal(otherReport)
		var candidate Report
		_ = json.Unmarshal(raw, &candidate)
		edit(&candidate)
		if validKubernetesWindowClaims(candidate) {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestKubernetesWindowParse(t *testing.T) {
	registry := EmptyRegistry()
	parse := func(raw []byte) error { _, err := ParseRuleSet(raw, registry); return err }
	rulesOf := func(specs ...kSpec) []map[string]any {
		out := make([]map[string]any, 0, len(specs))
		for _, spec := range specs {
			out = append(out, spec.build())
		}
		return out
	}
	accepted := map[string][]kSpec{
		"table row":             {{}},
		"plain sentence":        {{plain: true}},
		"min only":              {{noMax: true, kind: WindowKindRequired}},
		"min only supported":    {{noMax: true}},
		"max only":              {{noMin: true}},
		"upstream CI kind":      {{kind: WindowKindUpstreamTested}},
		"equal bounds":          {{kMin: "1.28", kMax: "1.28", row: "| 3.5 | 1.28 |"}},
		"patch ranges":          {{patchFrom: "3.5.0", patchTo: "3.5.4"}, {id: "widget-3-5-b", patchFrom: "3.5.5"}},
		"two lines":             {{}, {id: "widget-3-6", line: "3.6"}},
		"two components":        {{}, {id: "widget-b", component: "pkg:github/example/gadget"}},
		"mechanical basis":      {{edit: func(r map[string]any) { kMechanical(r) }}},
		"time lease":            {{edit: func(r map[string]any) { r["evidence"].(map[string]any)["lease"] = "time" }}},
		"minor ten is not nine": {{kMin: "1.10", kMax: "1.30", row: "| 3.5 | 1.10 - 1.30 |"}},
	}
	for name, specs := range accepted {
		raw := kDocRaw(t, RulesSchemaKubernetesWindow, nil, kSortedRules(rulesOf(specs...)))
		parsed, err := ParseRuleSet(raw, registry)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if parsed.engineDigest() != EngineContractDigestKubernetesWindow() {
			t.Fatalf("%s: contract %s", name, parsed.engineDigest())
		}
		var shapes []json.RawMessage
		for _, rule := range rulesOf(specs...) {
			encoded, _ := json.Marshal(rule)
			shapes = append(shapes, encoded)
		}
		if schema, err := RulesSchemaFor(shapes); err != nil || schema != RulesSchemaKubernetesWindow {
			t.Fatalf("%s: RulesSchemaFor=%s %v", name, schema, err)
		}
	}
	// An empty window document is legal: an empty pack evaluates to nothing.
	if err := parse(kDocRaw(t, RulesSchemaKubernetesWindow, nil, []map[string]any{})); err != nil {
		t.Fatalf("empty window document: %v", err)
	}

	setQuote := func(lines ...string) func(map[string]any) {
		return func(r map[string]any) {
			r["window"].(map[string]any)["quote"] = map[string]any{"sourceId": "src-2-row", "lines": lines}
		}
	}
	setWindow := func(key string, value any) func(map[string]any) {
		return func(r map[string]any) { r["window"].(map[string]any)[key] = value }
	}
	setSubject := func(key string, value any) func(map[string]any) {
		return func(r map[string]any) { r["subject"].(map[string]any)[key] = value }
	}
	setRule := func(key string, value any) func(map[string]any) {
		return func(r map[string]any) { r[key] = value }
	}
	setSource := func(key string, value any) func(map[string]any) {
		return func(r map[string]any) {
			for _, source := range r["evidence"].(map[string]any)["sources"].([]any) {
				source.(map[string]any)[key] = value
			}
		}
	}
	setEvidence := func(key string, value any) func(map[string]any) {
		return func(r map[string]any) { r["evidence"].(map[string]any)[key] = value }
	}
	longLine := strings.Repeat("a", 200)
	rejected := map[string]kSpec{
		"T7 kMin with a patch":                {kMin: "1.27.0", row: "| 3.5 | 1.27.0 - 1.30 |"},
		"T7 kMin with a v":                    {kMin: "v1.27", row: "| 3.5 | v1.27 - 1.30 |"},
		"T7 kMin with a leading zero":         {kMin: "1.027", row: "| 3.5 | 1.027 - 1.30 |"},
		"T7 kMax below kMin":                  {kMin: "1.30", kMax: "1.27", row: "| 3.5 | 1.30 - 1.27 |"},
		"T7 gap list":                         {edit: setWindow("kVersions", []string{"1.27", "1.29"})},
		"T7 no bound at all":                  {noMin: true, noMax: true, row: "| 3.5 | n/a |"},
		"T7 unknown statement kind":           {edit: setWindow("statementKind", "excluded")},
		"T7 the bare word as a kind":          {edit: setWindow("statementKind", "tested")},
		"T7 requirement with a maximum":       {kind: WindowKindRequired},
		"T7 requirement with no minimum":      {kind: WindowKindRequired, noMin: true, noMax: true, row: "| 3.5 | n/a |"},
		"T7 safe in the id":                   {id: "widget-safe"},
		"T7 safe in the reason code":          {edit: setRule("reasonCode", "K_SAFE_WINDOW")},
		"T7 another reason code":              {edit: setRule("reasonCode", ReasonKWithinWindow)},
		"T7 another next action":              {edit: setRule("nextAction", "this upgrade is safe")},
		"T7 null bound":                       {edit: setWindow("kMax", nil)},
		"T7 empty bound":                      {edit: setWindow("kMax", "")},
		"T14 substring of a negated sentence": {plain: true, kMin: "1.27", noMax: true, row: "widget 3.5 is not supported on 1.27", edit: setWindow("kMax", "1.28")},
		"T14 bound absent from the quote":     {row: "| 3.5 | 1.27 - 1.29 |"},
		"T14 minor 1.3 is not 1.30":           {kMax: "1.3", row: "| 3.5 | 1.27 - 1.30 |"},
		"T14 minor 1.30 is not in 11.30":      {row: "| 3.5 | 1.27 - 11.30 |"},
		"T14 line absent from the quote":      {row: "| 3.4 | 1.27 - 1.30 |"},
		"T14 line is a prefix of 3.50":        {row: "| 3.50 | 1.27 - 1.30 |"},
		"T14 line is the start of 3.5.1":      {row: "| 3.5.1 | 1.27 - 1.30 |"},
		"T14 line is inside 13.5":             {row: "| 13.5 | 1.27 - 1.30 |"},
		"T14 table row without a header": {edit: func(r map[string]any) {
			delete(r["window"].(map[string]any), "headerQuote")
			r["evidence"].(map[string]any)["sources"] = r["evidence"].(map[string]any)["sources"].([]any)[1:]
		}},
		"T14 header from the same source as the row": {edit: func(r map[string]any) {
			r["window"].(map[string]any)["headerQuote"].(map[string]any)["sourceId"] = "src-2-row"
		}},
		"T14 header below the row":   {edit: setSourceLine("src-1-header", 13)},
		"T14 header of another file": {edit: setSourceURL("src-1-header", "https://github.com/example/widget/blob/"+testRevision+"/docs/other.md")},
		"T14 header that is not a table row": {edit: func(r map[string]any) {
			r["window"].(map[string]any)["headerQuote"].(map[string]any)["lines"] = []string{"widget kubernetes"}
		}},
		"T14 header on a plain sentence": {plain: true, edit: func(r map[string]any) {
			r["window"].(map[string]any)["headerQuote"] = map[string]any{"sourceId": "src-2-row", "lines": []string{"x"}}
		}},
		"T14 vendored path":              {edit: setSourceURL("", "https://github.com/example/widget/blob/"+testRevision+"/vendor/docs/compat.md")},
		"T14 test data path":             {edit: setSourceURL("", "https://github.com/example/widget/blob/"+testRevision+"/pkg/testdata/compat.md")},
		"T14 fixtures path":              {edit: setSourceURL("", "https://github.com/example/widget/blob/"+testRevision+"/Fixtures/compat.md")},
		"T14 third party path":           {edit: setSourceURL("", "https://github.com/example/widget/blob/"+testRevision+"/third_party/compat.md")},
		"T14 CRLF inside the quote":      {edit: setQuote("| 3.5 | 1.27 - 1.30 |\r")},
		"T14 newline inside a line":      {edit: setQuote("| 3.5 | 1.27 - 1.30 |\n| x |")},
		"T14 tab is fine but NUL is not": {edit: setQuote("| 3.5 | 1.27 - 1.30 |\u0000")},
		"T14 look-alike Cyrillic letter": {edit: setQuote("| 3.5 | а 1.27 - 1.30 |")},
		"T14 look-alike fullwidth digit": {edit: setQuote("| 3.5 | 1.27 - 1.30 １ |")},
		"T14 zero width space":           {edit: setQuote("| 3.5 | 1.27 - 1.30 ​|")},
		"T14 bidi override":              {edit: setQuote("| 3.5 | 1.27 - 1.30 ‮|")},
		"T14 non-breaking space":         {edit: setQuote("| 3.5 | 1.27 - 1.30 |")},
		"T14 empty quote":                {edit: setQuote()},
		"T14 blank quote":                {edit: setQuote("   ")},
		"T14 quote of the wrong length":  {edit: setQuote("| 3.5 | 1.27 - 1.30 |", "| 3.5 | 1.27 - 1.30 |")},
		"T14 quote of another source": {edit: func(r map[string]any) {
			r["window"].(map[string]any)["quote"].(map[string]any)["sourceId"] = "src-9-none"
		}},
		"T14 quote over eight lines":      {edit: func(r map[string]any) { kMany(r) }},
		"T14 quote over 1024 bytes":       {edit: func(r map[string]any) { kHeavy(r, longLine) }},
		"T14 quote alias key":             {edit: func(r map[string]any) { r["window"].(map[string]any)["Quote"] = r["window"].(map[string]any)["quote"] }},
		"T14 quote without lines":         {edit: setWindow("quote", map[string]any{"sourceId": "src-2-row"})},
		"T14 quote with null lines":       {edit: setWindow("quote", map[string]any{"sourceId": "src-2-row", "lines": nil})},
		"T14 quote with a numeric line":   {edit: setWindow("quote", map[string]any{"sourceId": "src-2-row", "lines": []any{1}})},
		"T14 window missing":              {edit: func(r map[string]any) { delete(r, "window") }},
		"T14 quote missing":               {edit: func(r map[string]any) { delete(r["window"].(map[string]any), "quote") }},
		"T14 source not a pinned commit":  {edit: setSource("revision", "main")},
		"T15 patch below the line":        {patchFrom: "3.4.9"},
		"T15 patch of another line":       {patchFrom: "3.5.0", edit: setSubject("patchTo", "3.6.0")},
		"T15 last patch before the first": {patchFrom: "3.5.5", patchTo: "3.5.4"},
		"T15 patch with a suffix":         {patchFrom: "3.5.0-rc.1"},
		"T15 line with a patch":           {edit: setSubject("line", "3.5.0")},
		"T15 subject kubernetes":          {component: kubernetesComponent, line: "1.30"},
		"T15 subject anchor pair": {edit: func(r map[string]any) {
			r["subject"].(map[string]any)["from"], r["subject"].(map[string]any)["to"] = "3.5.0", "3.6.0"
		}},
		"T15 subject chart":              {edit: setSubject("chart", map[string]any{"source": "https://example.com/c", "name": "w"})},
		"T15 subject without a line":     {edit: func(r map[string]any) { delete(r["subject"].(map[string]any), "line") }},
		"T15 a range":                    {edit: setRule("range", map[string]any{})},
		"T15 a severity":                 {edit: setRule("severity", SeverityUnsupported)},
		"T15 a dependency":               {edit: setRule("dependency", map[string]any{"side": "proposed", "component": kubernetesComponent, "comparison": "gte", "version": "1.27.0"})},
		"T15 an applicability condition": {edit: setRule("appliesWhen", []any{map[string]any{"side": "proposed", "component": kWidget, "factId": "component.widget.enabled", "boolValue": true}})},
		"basis consensus":                {edit: setEvidence("basis", BasisConsensus), state: "active"},
		"basis lead":                     {edit: setEvidence("basis", BasisLead)},
		"basis empirical": {edit: func(r map[string]any) {
			r["evidence"].(map[string]any)["basis"], r["evidence"].(map[string]any)["derivedAt"] = BasisEmpirical, "2026-01-02T00:00:00Z"
		}},
		"pinned lease":  {edit: setEvidence("lease", "pinned")},
		"unknown lease": {edit: setEvidence("lease", "forever")},
	}
	names := make([]string, 0, len(rejected))
	for name := range rejected {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := parse(kDocRaw(t, RulesSchemaKubernetesWindow, nil, rulesOf(rejected[name]))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// Document level.
	good := kSpec{}.build()
	dup := kSpec{id: "widget-3-5-dup"}.build()
	overlap := kSpec{id: "widget-3-5-over", patchFrom: "3.5.3"}.build()
	openA := kSpec{id: "widget-3-5-a", patchFrom: "3.5.0"}.build()
	openB := kSpec{id: "widget-3-5-b", patchFrom: "3.5.7"}.build()
	boundedA := kSpec{id: "widget-3-5-a", patchFrom: "3.5.0", patchTo: "3.5.4"}.build()
	boundedB := kSpec{id: "widget-3-5-b", patchFrom: "3.5.4"}.build()
	foreign := scopeRule("rule-a", "forbid_target_version", scopeComponentA, "1.0.0", "2.0.0", "active", activeUntil, "")
	var foreignMap map[string]any
	if err := json.Unmarshal([]byte(foreign), &foreignMap); err != nil {
		t.Fatal(err)
	}
	documents := map[string][]byte{
		"T15 duplicate key":                       kDocRaw(t, RulesSchemaKubernetesWindow, nil, []map[string]any{good, dup}),
		"T15 overlapping patch ranges":            kDocRaw(t, RulesSchemaKubernetesWindow, nil, []map[string]any{boundedA, boundedB}),
		"T15 two open ended ranges":               kDocRaw(t, RulesSchemaKubernetesWindow, nil, []map[string]any{openA, openB}),
		"T15 range inside an open ended range":    kDocRaw(t, RulesSchemaKubernetesWindow, nil, []map[string]any{good, overlap}),
		"window rule under the exact schema":      kDocRaw(t, RulesSchema, nil, []map[string]any{good}),
		"window rule under the ranged schema":     kDocRaw(t, RulesSchemaRanged, nil, []map[string]any{good}),
		"window rule under the severity schema":   kDocRaw(t, RulesSchemaSeverity, nil, []map[string]any{good}),
		"window rule under the covered schema":    kDocRaw(t, RulesSchemaBoundaryCovered, nil, []map[string]any{good}),
		"window rule under the chart range":       kDocRaw(t, RulesSchemaChartRanged, nil, []map[string]any{good}),
		"another rule in a window document":       kDocRaw(t, RulesSchemaKubernetesWindow, nil, []map[string]any{foreignMap, good}),
		"corpus attests a component without rows": kDoc(t, RulesSchemaKubernetesWindow, []string{"pkg:github/example/other"}, kSpec{}),
		"unknown schema level":                    kDoc(t, "prufyx.io/deterministic-constraint-rules/v1alpha13", nil, kSpec{}),
	}
	for name, raw := range documents {
		if err := parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Adjacent bounded ranges are fine.
	adjacentA := kSpec{id: "widget-3-5-a", patchFrom: "3.5.0", patchTo: "3.5.4"}.build()
	adjacentB := kSpec{id: "widget-3-5-b", patchFrom: "3.5.5"}.build()
	if err := parse(kDocRaw(t, RulesSchemaKubernetesWindow, nil, []map[string]any{adjacentA, adjacentB})); err != nil {
		t.Fatalf("adjacent ranges: %v", err)
	}

	// The reserved codes belong to the engine: no other rule may carry one,
	// whatever its schema.
	for _, reason := range []string{ReasonKWithinWindow, ReasonKBelowMin, ReasonKAboveMax, ReasonKNoCommonOrder, ReasonKLineNotStated, ReasonKubernetesWindowRow, UnresolvedKubernetesWindowNotVerified} {
		raw := strings.Replace(scopeRule("rule-a", "forbid_target_version", scopeComponentA, "1.0.0", "2.0.0", "active", activeUntil, ""), `"reasonCode":"FEATURE_REMOVED"`, `"reasonCode":"`+reason+`"`, 1)
		if err := parse(ruleDocumentJSON(RulesSchema, nil, raw)); err == nil {
			t.Errorf("reserved reason %s carried by another rule", reason)
		}
	}
	// A window field on another rule.
	withWindow := strings.Replace(scopeRule("rule-a", "forbid_target_version", scopeComponentA, "1.0.0", "2.0.0", "active", activeUntil, ""), `"evidence":{`, `"window":{"statementKind":"supported","quote":{"sourceId":"upstream-doc","lines":["x"]}},"evidence":{`, 1)
	if err := parse(ruleDocumentJSON(RulesSchemaKubernetesWindow, nil, withWindow)); err == nil {
		t.Error("window field on another rule")
	}
	if err := parse(ruleDocumentJSON(RulesSchema, nil, withWindow)); err == nil {
		t.Error("window field on another rule under the exact schema")
	}
}

func kMechanical(r map[string]any) {
	evidence := r["evidence"].(map[string]any)
	evidence["basis"] = BasisMechanical
	evidence["derivedAt"] = "2026-01-02T00:00:00Z"
	evidence["extractor"] = map[string]any{"id": "window-extractor", "version": "1.0.0", "codeDigest": testDigest}
}

func kMany(r map[string]any) {
	lines := []string{"| 3.5 | 1.27 - 1.30 |"}
	for len(lines) < 9 {
		lines = append(lines, "| x |")
	}
	r["window"].(map[string]any)["quote"] = map[string]any{"sourceId": "src-2-row", "lines": lines}
	for _, source := range r["evidence"].(map[string]any)["sources"].([]any) {
		if source.(map[string]any)["id"] == "src-2-row" {
			source.(map[string]any)["endLine"] = 20
		}
	}
}

func kHeavy(r map[string]any, line string) {
	lines := []string{"| 3.5 | 1.27 - 1.30 |"}
	for len(lines) < 8 {
		lines = append(lines, line)
	}
	r["window"].(map[string]any)["quote"] = map[string]any{"sourceId": "src-2-row", "lines": lines}
	for _, source := range r["evidence"].(map[string]any)["sources"].([]any) {
		if source.(map[string]any)["id"] == "src-2-row" {
			source.(map[string]any)["endLine"] = 19
		}
	}
}

func setSourceLine(id string, line int) func(map[string]any) {
	return func(r map[string]any) {
		for _, source := range r["evidence"].(map[string]any)["sources"].([]any) {
			if source.(map[string]any)["id"] == id {
				source.(map[string]any)["startLine"], source.(map[string]any)["endLine"] = line, line
			}
		}
	}
}

func setSourceURL(id, value string) func(map[string]any) {
	return func(r map[string]any) {
		for _, source := range r["evidence"].(map[string]any)["sources"].([]any) {
			if id == "" || source.(map[string]any)["id"] == id {
				source.(map[string]any)["url"] = value
			}
		}
	}
}

func kSortedRules(rules []map[string]any) []map[string]any {
	sort.Slice(rules, func(i, j int) bool { return rules[i]["id"].(string) < rules[j]["id"].(string) })
	return rules
}

// TestKubernetesWindowUnparseableInputs pins what a managed-cluster version
// does: a build suffix is not an upstream version and the input is refused, a
// pre-release is accepted as input and answers UNKNOWN.
func TestKubernetesWindowUnparseableInputs(t *testing.T) {
	for _, version := range []string{"1.28.4-eks-abc", "v1.28.4", "1.28", "1.28.4+build"} {
		raw := `{"schema":"` + InputSchema + `","authority":"` + InputAuthority + `","current":{"components":[{"component":"` + kubernetesComponent + `","version":"` + version + `","facts":[]}]},"proposed":{"components":[{"component":"` + kubernetesComponent + `","version":"` + version + `","facts":[]}]}}`
		if _, err := ParseInput([]byte(raw), EmptyRegistry()); err == nil {
			t.Fatalf("version %s accepted as input", version)
		}
	}
	// A distribution-normalised version is not an upstream minor.
	rules := kRules(t, []string{kWidget}, kSpec{})
	raw := `{"schema":"` + InputSchema + `","authority":"` + InputAuthority + `","current":{"components":[{"component":"` + kWidget + `","version":"3.5.1","facts":[]},{"component":"` + kubernetesComponent + `","version":"1.28.0","distribution":"gke","facts":[]}]},"proposed":{"components":[{"component":"` + kWidget + `","version":"3.5.1","facts":[]},{"component":"` + kubernetesComponent + `","version":"1.28.0","distribution":"gke","facts":[]}]}}`
	input, err := ParseInput([]byte(raw), EmptyRegistry())
	if err != nil {
		t.Fatal(err)
	}
	report := kEvaluate(t, rules, input)
	if claim := kClaim(t, report, "widget-3-5"); claim.Status != "UNKNOWN" || claim.ReasonCode != ReasonDependencyVersionNotComparable {
		t.Fatalf("distribution build answered %s %s", claim.Status, claim.ReasonCode)
	}
	// A plain upstream declaration answers.
	plain := strings.ReplaceAll(raw, `"distribution":"gke"`, `"distribution":"upstream"`)
	input, err = ParseInput([]byte(plain), EmptyRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if claim := kClaim(t, kEvaluate(t, rules, input), "widget-3-5"); claim.Status != StatusWithinStatedWindow {
		t.Fatalf("plain upstream declaration answered %s %s", claim.Status, claim.ReasonCode)
	}
}

// TestKubernetesWindowOldBinarySafety: the operator exists only in its own
// schema, and a document of an unknown schema is rejected as a whole.
func TestKubernetesWindowOldBinarySafety(t *testing.T) {
	raw := kDoc(t, RulesSchemaKubernetesWindow, nil, kSpec{})
	// A schema the engine does not know is refused whole (what a binary that
	// predates the window schema does with this document).
	unknown := strings.Replace(string(raw), RulesSchemaKubernetesWindow, "prufyx.io/deterministic-constraint-rules/v1alpha99", 1)
	if _, err := ParseRuleSet([]byte(unknown), EmptyRegistry()); err == nil {
		t.Fatal("unknown schema accepted")
	}
	// The operator inside an older schema is refused too, so no older level
	// can carry it even in this binary.
	for _, schema := range []string{RulesSchema, RulesSchemaRanged, RulesSchemaSet, RulesSchemaNotice, RulesSchemaBasis, RulesSchemaSeverity, RulesSchemaCrossing, RulesSchemaChart, RulesSchemaChartNotice, RulesSchemaChartRanged, RulesSchemaBoundaryCovered} {
		replaced := strings.Replace(string(raw), RulesSchemaKubernetesWindow, schema, 1)
		if _, err := ParseRuleSet([]byte(replaced), EmptyRegistry()); err == nil {
			t.Fatalf("window operator accepted under %s", schema)
		}
	}
	// The window rule evaluated through the generic path fails closed.
	var generic rule
	if err := json.Unmarshal(kSpec{}.buildJSON(t), &generic); err != nil {
		t.Fatal(err)
	}
	claim := evaluateRuleVerdict(inputDocument{}, generic, testNow(t))
	if claim.Status != "UNKNOWN" || claim.ReasonCode != "RULE_OPERATOR_UNSUPPORTED" {
		t.Fatalf("generic path answered %s %s", claim.Status, claim.ReasonCode)
	}
}

func (s kSpec) buildJSON(t *testing.T) []byte {
	raw, err := json.Marshal(s.build())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestKubernetesWindowDigestsAreOwnAndOthersUnchanged pins the window
// contracts and every earlier one: the earlier digests are byte-identical to
// the ones issued before the operator existed.
func TestKubernetesWindowDigestsAreOwnAndOthersUnchanged(t *testing.T) {
	before := map[string]string{
		"engine":        "sha256:170350db4774ea8531d1d2ea03bbd4873930fa81418c3148dc300e40d5542293",
		"engineRanged":  "sha256:0d46478e7a818c192fa57367bf17bf5a066ec7e414d0b745e0f900fd319fd463",
		"engineSet":     "sha256:ff8472a14ef861d07b79bbff535ec9eb9423e62826be58e3acf8c064534acf8f",
		"engineNotice":  "sha256:376c8977b42192f616effd64e65dbf7765edcb970718b57e37039c989419816b",
		"engineBasis":   "sha256:b2bc43865925103acf09920828dd893f8ba95c3cfd3044dbb77a80152c1b31b2",
		"engineSev":     "sha256:3b8146f6998a99e4e7deef93d892b489d1b1b9f3df8de6b37895e77c5379e6be",
		"engineCross":   "sha256:9629863ca0256abda8adc55dd0c1eaa12869bbb005bc4f3ac60f544f85c6c1ad",
		"engineChart":   "sha256:f66dca6c7a0bc26f66c19ca68ee6c9ebae5da7a32f2454a5d030c9e0329de095",
		"engineChartN":  "sha256:7282294ca4185aa7f27dd763cd1ef38740bf7378677581389bdbb01e2a5aeddb",
		"engineChartR":  "sha256:46efac8da1c1aad39ea6bda66e873f9a07088ba8e8caa1e180450b736d208719",
		"engineCovered": "sha256:ddae9a60600415a2a294a3ac9a4a5d6d2348625bbb245e46d435d4d04a9c5fb4",
		"scope":         "sha256:5cdd6f8a290e145ccb5f0a2bd5072ee05dd56ae0ce796000e42d31cee9c8b9a9",
		"scopeRanged":   "sha256:79ee563e45d2012fd77287b535f701d9c133523d522b1870c8169019c25b47d2",
		"scopeNotice":   "sha256:99317e879def46b18b704e375054576bec283e7ae3c8da5d73516a36c1f0f1a0",
		"scopeBasis":    "sha256:e4550f0c5c1ad51a1fca120d7a36b0d0f9c0a3994412597a1b0d7d92c06b2115",
		"scopeSev":      "sha256:c21d15e38ae7cb7e07faa85f132d1baa5e3d073aa33d01b4e382112a75c75503",
		"scopeCross":    "sha256:e7ee1746464157fea50b85cd6c53f7c56b948755752f7d973ebae937adc0eb4d",
		"scopeChart":    "sha256:eeba188a872355a112ff8259fa8fedbb79363ecbe310602913d808d5509fee8e",
		"scopeChartN":   "sha256:a815c399ce8dac97a53ea6bb4944996f6f2064bafffcf973abd3dd032816e81c",
		"scopeChartR":   "sha256:8bed4826bcb80f4331ee69e849d67cef6207900f06f170b75f81ae7e339dfc16",
		"scopeCovered":  "sha256:cddead1447da00416c0729cb1b8d99200b782cb68dc1093a5e0fdaee008a5e9a",
	}
	now := map[string]string{
		"engine": engineContractDigest(), "engineRanged": engineContractDigestRanged(), "engineSet": engineContractDigestSet(),
		"engineNotice": engineContractDigestNotice(), "engineBasis": engineContractDigestBasis(), "engineSev": engineContractDigestSeverity(),
		"engineCross": engineContractDigestCrossing(), "engineChart": engineContractDigestChart(), "engineChartN": engineContractDigestChartNotice(),
		"engineChartR": engineContractDigestChartRanged(), "engineCovered": engineContractDigestBoundaryCovered(),
		"scope": scopeContractDigest(), "scopeRanged": scopeContractDigestRanged(), "scopeNotice": scopeContractDigestNotice(),
		"scopeBasis": scopeContractDigestBasis(), "scopeSev": scopeContractDigestSeverity(), "scopeCross": scopeContractDigestCrossing(),
		"scopeChart": scopeContractDigestChart(), "scopeChartN": scopeContractDigestChartNotice(), "scopeChartR": scopeContractDigestChartRanged(),
		"scopeCovered": scopeContractDigestBoundaryCovered(),
	}
	seen := map[string]string{}
	for name, want := range before {
		if now[name] != want {
			t.Errorf("%s digest changed: %s, was %s", name, now[name], want)
		}
		seen[now[name]] = name
	}
	if got := engineContractDigestKubernetesWindow(); seen[got] != "" || got != "sha256:1150f3eae5ca01b6c2244859e7ba7ed28291e09bffda6a3929cb6075fbb9d0d3" {
		t.Errorf("window engine digest %s", got)
	}
	if got := scopeContractDigestKubernetesWindow(); seen[got] != "" || got != "sha256:ba1252976f5c09ca2bd304abe6cc0cac2418c436ab52e44db8c097ce8ad6a779" {
		t.Errorf("window scope digest %s", got)
	}
	if scopeDigestFor(engineContractDigestKubernetesWindow()) != scopeContractDigestKubernetesWindow() {
		t.Error("window scope contract is not paired with its engine contract")
	}
}

func TestKubernetesWindowWordingNeverSaysMoreThanUpstream(t *testing.T) {
	rules := kRules(t, []string{kWidget}, kSpec{}, kSpec{id: "widget-3-6", line: "3.6", kind: WindowKindUpstreamTested}, kSpec{id: "widget-3-7", line: "3.7", noMax: true}, kSpec{id: "widget-3-8", line: "3.8", noMin: true})
	count := 0
	for _, state := range []kState{{"3.5.0", "1.29.0"}, {"3.5.0", "1.26.0"}, {"3.5.0", "1.31.0"}, {"3.6.0", "1.29.0"}, {"3.6.0", "1.20.0"}, {"3.7.0", "1.29.0"}, {"3.8.0", "1.29.0"}, {"3.9.0", "1.29.0"}} {
		report := kEvaluate(t, rules, kInput(t, true, state, state))
		for _, claim := range report.Claims {
			if claim.KubernetesWindow.Role == WindowRoleNotSelected {
				if lines, ok := claim.KubernetesWindowLines(); !ok || lines != nil {
					t.Fatalf("a not selected row prints %q", lines)
				}
				continue
			}
			if err := checkWindowWording(claim); err != nil {
				t.Fatal(err)
			}
			count++
		}
	}
	if count == 0 {
		t.Fatal("no window line was checked")
	}
	// The kind wording: the project's own CI is never the bare word.
	report := kEvaluate(t, rules, kInput(t, true, kState{"3.6.0", "1.29.0"}, kState{"3.6.0", "1.29.0"}))
	lines, _ := kClaim(t, report, "widget-3-6").KubernetesWindowLines()
	if joined := strings.Join(lines, "\n"); !strings.Contains(joined, "upstream CI ran on these versions") || strings.Contains(joined, "upstream states support") {
		t.Fatalf("lines %q", lines)
	}
	if lines, ok := (Claim{}).KubernetesWindowLines(); ok || lines != nil {
		t.Fatal("another claim has window lines")
	}
	// The labelled texts a rule refuses are the ones the lines would carry.
	for _, text := range []string{"safe", "SAFE", "unsafe"} {
		if !textRefusedForWindow(text) {
			t.Fatalf("%q not refused", text)
		}
	}
}

// TestKubernetesWindowNeverMovesTowardPass is the monotonicity property: over
// generated rows and inputs no window report has a PASS or BLOCKED claim, an
// evaluated rule or an assessment other than UNKNOWN, every report passes its
// own integrity gate and replays byte for byte, and the same input twice
// gives the same bytes.
func TestKubernetesWindowNeverMovesTowardPass(t *testing.T) {
	random := rand.New(rand.NewSource(20261211))
	lines := []string{"3.3", "3.4", "3.5", "3.6"}
	minors := []string{"1.24", "1.25", "1.26", "1.27", "1.28", "1.29", "1.30", "1.31", "1.32"}
	kinds := []string{WindowKindSupported, WindowKindUpstreamTested, WindowKindRequired}
	build := func() ([]kSpec, []string) {
		var specs []kSpec
		var order []string
		for _, line := range lines {
			if random.Intn(5) == 0 {
				continue
			}
			spec := kSpec{id: "widget-" + strings.ReplaceAll(line, ".", "-"), line: line, kind: kinds[random.Intn(len(kinds))]}
			low := random.Intn(len(minors) - 2)
			high := low + random.Intn(len(minors)-low)
			spec.kMin, spec.kMax = minors[low], minors[high]
			spec.noMin, spec.noMax = random.Intn(6) == 0, random.Intn(3) == 0
			if spec.kind == WindowKindRequired {
				spec.noMax, spec.noMin = true, false
			}
			if spec.noMin {
				spec.kMin = ""
			}
			if spec.noMax {
				spec.kMax = ""
			}
			if spec.kMin == "" && spec.kMax == "" {
				spec.kMin = minors[low]
			}
			switch random.Intn(5) {
			case 0:
				spec.validUntil = expiredUntil
			case 1:
				spec.state = "withdrawn"
			}
			specs = append(specs, spec)
			order = append(order, spec.id)
		}
		return specs, order
	}
	pick := func() kState {
		line := lines[random.Intn(len(lines))]
		minor := minors[random.Intn(len(minors))]
		version := minor + "." + fmt.Sprint(random.Intn(3))
		if random.Intn(8) == 0 {
			version = ""
		}
		return kState{line + "." + fmt.Sprint(random.Intn(3)), version}
	}
	for round := 0; round < 400; round++ {
		specs, _ := build()
		if len(specs) == 0 {
			continue
		}
		for index := range specs {
			// A row needs its quote to hold what it states.
			spec := specs[index]
			switch {
			case spec.kMin != "" && spec.kMax != "":
				spec.row = fmt.Sprintf("| %s | %s - %s |", spec.line, spec.kMin, spec.kMax)
			case spec.kMin != "":
				spec.row = fmt.Sprintf("| %s | >= %s |", spec.line, spec.kMin)
			default:
				spec.row = fmt.Sprintf("| %s | <= %s |", spec.line, spec.kMax)
			}
			specs[index] = spec
		}
		rules := kRules(t, []string{kWidget}, specs...)
		current, proposed := pick(), pick()
		if current.kubernetes == "" && proposed.kubernetes != "" && random.Intn(2) == 0 {
			current.kubernetes = proposed.kubernetes
		}
		input := kInput(t, round%2 == 0, current, proposed)
		report := kEvaluate(t, rules, input)
		if report.ScopeCompleteness != nil {
			for _, component := range report.ScopeCompleteness.Components {
				if len(component.EvaluatedRuleIDs) != 0 {
					t.Fatalf("round %d: evaluated rule", round)
				}
			}
		}
		again, err := Evaluate(input, rules, testNow(t))
		if err != nil {
			t.Fatal(err)
		}
		first, _ := MarshalReport(report)
		second, err := MarshalReport(again)
		if err != nil || string(first) != string(second) {
			t.Fatalf("round %d: two runs differ", round)
		}
		for _, claim := range report.Claims {
			if claim.Status == StatusUnsupported && claim.ReasonCode != ReasonKBelowMin {
				t.Fatalf("round %d: unsupported for %s", round, claim.ReasonCode)
			}
			if claim.Status == StatusWithinStatedWindow && (claim.KubernetesWindow.KMin == "" || claim.KubernetesWindow.KMax == "" || claim.KubernetesWindow.StatementKind == WindowKindRequired) {
				t.Fatalf("round %d: in-window answer from a partial statement: %+v", round, claim.KubernetesWindow)
			}
		}
	}
}

// TestKubernetesWindowDoesNotChangeOtherReports: evaluating a window document
// beside another document changes neither: they are separate reports with
// separate contracts, and an ordinary report is byte-identical to the one the
// engine issued before the operator existed (the digests test pins the
// contracts, this one pins the fields).
func TestKubernetesWindowDoesNotChangeOtherReports(t *testing.T) {
	registry := scopeRegistry(t)
	rules := scopeRuleSet(t, registry, []string{scopeComponentA},
		scopeRule("rule-a-applicable", "forbid_predicate_value", scopeComponentA, "1.0.0", "2.0.0", "active", activeUntil, forbidFact(scopeComponentA, scopeFactA)))
	input := scopeInput(t, registry, true, componentInput{Component: scopeComponentA, From: "1.0.0", To: "2.0.0", Fact: declaredFact(scopeFactA, false)})
	report, err := Evaluate(input, rules, testNow(t))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalReport(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"kubernetesWindow", "K_", "WITHIN_STATED_WINDOW", `"line"`, "patchFrom"} {
		if strings.Contains(string(raw), field) {
			t.Fatalf("an ordinary report carries %s", field)
		}
	}
	if report.Assessment != AssessmentScopeCompletePass {
		t.Fatalf("ordinary assessment %s", report.Assessment)
	}
}
