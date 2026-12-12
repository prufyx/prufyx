// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// TestKubernetesWindowDecidedEndpointIsNeverMasked: when the proposed state is
// decided outside the window, no mixed-state analysis may replace that answer.
func TestKubernetesWindowDecidedEndpointIsNeverMasked(t *testing.T) {
	oldRow := kSpec{id: "widget-3-4", line: "3.4", kMin: "1.25", kMax: "1.28"}
	newRow := kSpec{}
	cases := []struct {
		name  string
		specs []kSpec
		cur   kState
		prop  kState
		want  kWant
	}{
		// No row for the current line: the proposed state is below the minimum
		// of the 3.5 window, whatever the current line says.
		{"current line without a row", []kSpec{newRow}, kState{"3.4.0", "1.24.0"}, kState{"3.5.0", "1.26.0"}, kWant{StatusUnsupported, ReasonKBelowMin}},
		// Both mixed states are decided outside their windows and the proposed
		// state is below the minimum.
		{"both mixed decided, endpoint below", []kSpec{oldRow, newRow}, kState{"3.4.0", "1.26.0"}, kState{"3.5.0", "1.24.0"}, kWant{StatusUnsupported, ReasonKBelowMin}},
		// Both mixed states are decided outside and the proposed state is
		// above the maximum.
		{"both mixed decided, endpoint above", []kSpec{oldRow, newRow}, kState{"3.4.0", "1.26.0"}, kState{"3.5.0", "1.31.0"}, kWant{"UNKNOWN", ReasonKAboveMax}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules := kRules(t, []string{kWidget}, tc.specs...)
			report := kEvaluate(t, rules, kInput(t, true, tc.cur, tc.prop))
			claim := kClaim(t, report, "widget-3-5")
			if claim.Status != tc.want.status || claim.ReasonCode != tc.want.reason {
				t.Fatalf("got %s %s, want %s %s", claim.Status, claim.ReasonCode, tc.want.status, tc.want.reason)
			}
			if claim.KubernetesWindow.Ordering != "" {
				t.Fatalf("an order is stated for an answer outside the window: %+v", claim.KubernetesWindow)
			}
			if tc.want.status == StatusUnsupported && report.ScopeCompleteness.UnresolvedReason != UnresolvedUnsupportedCombination {
				t.Fatalf("unresolved %s", report.ScopeCompleteness.UnresolvedReason)
			}
		})
	}
}

// TestKubernetesWindowRowChangeNeedsAnOrder: the mixed-state analysis is
// triggered by a change of row, not only of line, so two patch ranges of one
// line cannot be crossed with a Kubernetes change that no window covers.
func TestKubernetesWindowRowChangeNeedsAnOrder(t *testing.T) {
	rowA := kSpec{id: "widget-3-5-a", patchTo: "3.5.4", kMin: "1.27", kMax: "1.28"}
	t.Run("no common order inside one line", func(t *testing.T) {
		rowB := kSpec{id: "widget-3-5-b", patchFrom: "3.5.5", kMin: "1.29", kMax: "1.30"}
		rules := kRules(t, []string{kWidget}, rowA, rowB)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.5.0", "1.28.0"}, kState{"3.5.9", "1.30.0"}))
		claim := kClaim(t, report, "widget-3-5-b")
		if claim.Status != "UNKNOWN" || claim.ReasonCode != ReasonKNoCommonOrder {
			t.Fatalf("got %s %s", claim.Status, claim.ReasonCode)
		}
		if claim.KubernetesWindow.CurrentState == nil || claim.KubernetesWindow.CurrentState.Status != StatusWithinStatedWindow {
			t.Fatalf("current state %+v", claim.KubernetesWindow.CurrentState)
		}
		if other := kClaim(t, report, "widget-3-5-a"); other.ReasonCode != ReasonKRowNotSelected {
			t.Fatalf("row of the current patch range %s", other.ReasonCode)
		}
	})
	t.Run("an order inside one line", func(t *testing.T) {
		rowB := kSpec{id: "widget-3-5-b", patchFrom: "3.5.5", kMin: "1.28", kMax: "1.30"}
		rules := kRules(t, []string{kWidget}, rowA, rowB)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.5.0", "1.28.0"}, kState{"3.5.9", "1.30.0"}))
		claim := kClaim(t, report, "widget-3-5-b")
		if claim.Status != StatusWithinStatedWindow || claim.KubernetesWindow.Ordering != WindowOrderProjectFirst {
			t.Fatalf("got %s %+v", claim.Status, claim.KubernetesWindow)
		}
	})
	t.Run("same row needs no order", func(t *testing.T) {
		rowB := kSpec{id: "widget-3-5-b", patchFrom: "3.5.5", kMin: "1.29", kMax: "1.30"}
		rules := kRules(t, []string{kWidget}, rowA, rowB)
		report := kEvaluate(t, rules, kInput(t, true, kState{"3.5.5", "1.29.0"}, kState{"3.5.9", "1.30.0"}))
		claim := kClaim(t, report, "widget-3-5-b")
		if claim.Status != StatusWithinStatedWindow || claim.KubernetesWindow.Ordering != "" {
			t.Fatalf("got %s %+v", claim.Status, claim.KubernetesWindow)
		}
	})
}

// TestKubernetesWindowProjectVersionsArePlain: a project version that is not a
// plain X.Y.Z is never placed in a patch range. The input parser already
// refuses these, so the evaluator is called with the document directly.
func TestKubernetesWindowProjectVersionsArePlain(t *testing.T) {
	rules := kRules(t, []string{kWidget}, kSpec{})
	side := func(version string) inputSide {
		return inputSide{Components: []inputComponent{
			{Component: kWidget, Version: version},
			{Component: kubernetesComponent, Version: "1.28.0"},
		}}
	}
	document := func(current, proposed string) inputDocument {
		return inputDocument{Schema: InputSchema, Authority: InputAuthority, Current: side(current), Proposed: side(proposed)}
	}
	for _, pair := range [][2]string{
		{"3.5.1", "3.5.1-rc.1"}, {"3.5.1-rc.1", "3.5.1"}, {"3.5.1-rc.1", "3.5.1-rc.1"},
		{"3.5.1", "3.5.0-rc.1"}, {"3.5.0-rc.1", "3.5.1"},
	} {
		claims := evaluateKubernetesWindowRules(document(pair[0], pair[1]), rules.document.Rules, testNow(t))
		if claims[0].Status != "UNKNOWN" || claims[0].ReasonCode != ReasonDependencyVersionNotComparable {
			t.Fatalf("%s -> %s: got %s %s", pair[0], pair[1], claims[0].Status, claims[0].ReasonCode)
		}
	}
	claims := evaluateKubernetesWindowRules(document("3.5.1", "3.5.2"), rules.document.Rules, testNow(t))
	if claims[0].Status != StatusWithinStatedWindow {
		t.Fatalf("plain versions answered %s %s", claims[0].Status, claims[0].ReasonCode)
	}
}

// TestKubernetesWindowDistributionOnTheProjectSide: a distribution build of the
// project (either side) is not an upstream line.
func TestKubernetesWindowDistributionOnTheProjectSide(t *testing.T) {
	rules := kRules(t, []string{kWidget}, kSpec{})
	build := func(currentDistribution, proposedDistribution string) Input {
		part := func(distribution string) string {
			if distribution == "" {
				return ""
			}
			return `"distribution":"` + distribution + `",`
		}
		raw := `{"schema":"` + InputSchema + `","authority":"` + InputAuthority + `","current":{"components":[{"component":"` + kWidget + `","version":"3.5.1",` + part(currentDistribution) + `"facts":[]},{"component":"` + kubernetesComponent + `","version":"1.28.0","facts":[]}]},"proposed":{"components":[{"component":"` + kWidget + `","version":"3.5.1",` + part(proposedDistribution) + `"facts":[]},{"component":"` + kubernetesComponent + `","version":"1.29.0","facts":[]}]}}`
		input, err := ParseInput([]byte(raw), EmptyRegistry())
		if err != nil {
			t.Fatal(err)
		}
		return input
	}
	for name, input := range map[string]Input{
		"proposed project build": build("", "gke"),
		"current project build":  build("gke", ""),
		"both project builds":    build("gke", "gke"),
	} {
		claim := kClaim(t, kEvaluate(t, rules, input), "widget-3-5")
		if claim.Status != "UNKNOWN" || claim.ReasonCode != ReasonDependencyVersionNotComparable {
			t.Fatalf("%s answered %s %s", name, claim.Status, claim.ReasonCode)
		}
	}
	if claim := kClaim(t, kEvaluate(t, rules, build("upstream", "upstream")), "widget-3-5"); claim.Status != StatusWithinStatedWindow {
		t.Fatalf("plain upstream declaration answered %s %s", claim.Status, claim.ReasonCode)
	}
}

// TestKubernetesWindowRefusesAChartInput: a window document has no chart
// contract, so an input that declares a chart is refused whole, never half
// answered into a report that fails its own integrity gate.
func TestKubernetesWindowRefusesAChartInput(t *testing.T) {
	rules := kRules(t, []string{kWidget}, kSpec{})
	chart := `"chart":` + chartJSON(chartSource, chartName) + `,`
	raw := `{"schema":"` + InputSchema + `","authority":"` + InputAuthority + `","current":{"components":[{"component":"` + kWidget + `","version":"3.5.1",` + chart + `"facts":[]},{"component":"` + kubernetesComponent + `","version":"1.28.0","facts":[]}]},"proposed":{"components":[{"component":"` + kWidget + `","version":"3.5.1",` + chart + `"facts":[]},{"component":"` + kubernetesComponent + `","version":"1.29.0","facts":[]}]}}`
	input, err := ParseInput([]byte(raw), EmptyRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Evaluate(input, rules, testNow(t)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("chart input under a window document: %v", err)
	}
}

// TestKubernetesWindowMissingCurrentKubernetesAction: the missing side is named
// in the next action.
func TestKubernetesWindowMissingCurrentKubernetesAction(t *testing.T) {
	oldRow := kSpec{id: "widget-3-4", line: "3.4", kMin: "1.25", kMax: "1.28"}
	rules := kRules(t, []string{kWidget}, oldRow, kSpec{})
	report := kEvaluate(t, rules, kInput(t, false, kState{"3.4.0", ""}, kState{"3.5.0", "1.28.0"}))
	claim := kClaim(t, report, "widget-3-5")
	if claim.Status != "UNKNOWN" || claim.ReasonCode != "RULE_DEPENDENCY_COMPONENT_MISSING" {
		t.Fatalf("got %s %s", claim.Status, claim.ReasonCode)
	}
	if !strings.Contains(claim.NextAction, "on the current side") || strings.Contains(claim.NextAction, "no window answer") {
		t.Fatalf("next action %q", claim.NextAction)
	}
	// A patch change inside one line with the current Kubernetes missing is
	// the same question.
	rowA := kSpec{id: "widget-3-5-a", patchTo: "3.5.4"}
	rowB := kSpec{id: "widget-3-5-b", patchFrom: "3.5.5"}
	report = kEvaluate(t, kRules(t, []string{kWidget}, rowA, rowB), kInput(t, false, kState{"3.5.0", ""}, kState{"3.5.9", "1.28.0"}))
	if claim := kClaim(t, report, "widget-3-5-b"); claim.ReasonCode != "RULE_DEPENDENCY_COMPONENT_MISSING" || !strings.Contains(claim.NextAction, "on the current side") {
		t.Fatalf("got %s %q", claim.ReasonCode, claim.NextAction)
	}
}

// TestKubernetesWindowReservedReasonPrefix: the whole K_ prefix belongs to the
// engine, whether or not the engine issues the code yet.
func TestKubernetesWindowReservedReasonPrefix(t *testing.T) {
	for _, reason := range []string{"K_FUTURE_CODE", "K_", ReasonKWithinWindow, UnresolvedKubernetesWindowNotVerified} {
		if !reservedKubernetesWindowReason(reason) {
			t.Errorf("%s is not reserved", reason)
		}
	}
	for _, reason := range []string{"FEATURE_REMOVED", "KEY_REMOVED", "KUBERNETES_FEATURE_REMOVED", ""} {
		if reservedKubernetesWindowReason(reason) {
			t.Errorf("%s is reserved", reason)
		}
	}
	// A rule of another operator cannot carry a K_ code, under any schema.
	for _, schema := range []string{RulesSchema, RulesSchemaKubernetesWindow} {
		raw := strings.Replace(scopeRule("rule-a", "forbid_target_version", scopeComponentA, "1.0.0", "2.0.0", "active", activeUntil, ""), `"reasonCode":"FEATURE_REMOVED"`, `"reasonCode":"K_FUTURE_CODE"`, 1)
		if _, err := ParseRuleSet(ruleDocumentJSON(schema, nil, raw), EmptyRegistry()); err == nil {
			t.Errorf("K_ code carried by another rule under %s", schema)
		}
	}
	// A claim of another contract cannot carry one either.
	other := scopeRuleSet(t, scopeRegistry(t), nil, scopeRule("rule-a", "forbid_target_version", scopeComponentA, "1.0.0", "2.0.0", "active", activeUntil, ""))
	report, err := Evaluate(scopeInput(t, scopeRegistry(t), false, componentInput{Component: scopeComponentA, From: "1.0.0", To: "2.0.0"}), other, testNow(t))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(report)
	var candidate Report
	_ = json.Unmarshal(raw, &candidate)
	if !validKubernetesWindowClaims(candidate) {
		t.Fatal("the unmodified claim is refused")
	}
	candidate.Claims[0].ReasonCode = "K_FUTURE_CODE"
	if validKubernetesWindowClaims(candidate) {
		t.Fatal("a K_ reason code outside the window contract was accepted")
	}
}

// TestKubernetesWindowOtherRuleCannotCarryWindowSubjectFields: the subject line
// and patch bounds belong to window rules alone.
func TestKubernetesWindowOtherRuleCannotCarryWindowSubjectFields(t *testing.T) {
	plain := scopeRule("rule-a", "forbid_target_version", scopeComponentA, "1.0.0", "2.0.0", "active", activeUntil, "")
	if _, err := ParseRuleSet(ruleDocumentJSON(RulesSchema, nil, plain), EmptyRegistry()); err != nil {
		t.Fatalf("unmodified rule: %v", err)
	}
	for name, field := range map[string]string{"line": `"line":"1.0",`, "patchFrom": `"patchFrom":"1.0.0",`, "patchTo": `"patchTo":"1.0.5",`} {
		raw := strings.Replace(plain, `"subject":{`, `"subject":{`+field, 1)
		for _, schema := range []string{RulesSchema, RulesSchemaKubernetesWindow} {
			if _, err := ParseRuleSet(ruleDocumentJSON(schema, nil, raw), EmptyRegistry()); err == nil {
				t.Errorf("subject %s accepted on another rule under %s", name, schema)
			}
		}
	}
}

// TestKubernetesWindowIntegrityGateRederivesPlacement: a window claim whose
// disclosed proposed Kubernetes version does not lie where its status says is
// refused, even when every other field is consistent.
func TestKubernetesWindowIntegrityGateRederivesPlacement(t *testing.T) {
	rules := kRules(t, []string{kWidget}, kSpec{})
	clone := func(report Report) Report {
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		var copy Report
		if err := json.Unmarshal(raw, &copy); err != nil {
			t.Fatal(err)
		}
		return copy
	}
	within := kEvaluate(t, rules, kInput(t, true, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.30.0"}))
	below := kEvaluate(t, rules, kInput(t, true, kState{"3.5.1", "1.28.0"}, kState{"3.5.1", "1.26.9"}))
	for name, report := range map[string]Report{"within": within, "below": below} {
		if !validKubernetesWindowClaims(clone(report)) {
			t.Fatalf("%s: the unmodified report is refused", name)
		}
	}
	forgeries := map[string]struct {
		report  Report
		version string
	}{
		"within claim, version below the minimum": {within, "1.26.0"},
		"within claim, version above the maximum": {within, "1.31.0"},
		"within claim, no version":                {within, ""},
		"within claim, version not plain":         {within, "1.28.0-rc.1"},
		"unsupported claim, version inside":       {below, "1.28.0"},
		"unsupported claim, version above":        {below, "1.31.0"},
		"unsupported claim, no version":           {below, ""},
	}
	for name, forged := range forgeries {
		candidate := clone(forged.report)
		for index := range candidate.Claims {
			if candidate.Claims[index].KubernetesWindow != nil && candidate.Claims[index].KubernetesWindow.Role == WindowRoleAnswer {
				candidate.Claims[index].KubernetesWindow.ProposedKubernetes = forged.version
			}
		}
		if validKubernetesWindowClaims(candidate) {
			t.Errorf("%s: accepted", name)
		}
	}
}
