// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

const (
	windowTestWidget   = "pkg:github/example/widget"
	windowTestRevision = "d25610acbea3cd0e57f924f9f6bd9df99a7e33a3"
)

func windowTestRules(t *testing.T, kind string) constraintengine.RuleSet {
	t.Helper()
	url := "https://github.com/example/widget/blob/" + windowTestRevision + "/docs/compat.md"
	source := func(id string, line int) map[string]any {
		return map[string]any{"id": id, "url": url, "revision": windowTestRevision, "contentDigest": "sha256:" + strings.Repeat("a", 64), "startLine": line, "endLine": line}
	}
	rule := map[string]any{
		"id": "widget-3-5", "operator": constraintengine.OperatorKubernetesWindow,
		"subject": map[string]any{"component": windowTestWidget, "line": "3.5", "patchFrom": "3.5.0"},
		"window": map[string]any{
			"kMin": "1.27", "kMax": "1.30", "statementKind": kind,
			"quote":       map[string]any{"sourceId": "src-2-row", "lines": []string{"| 3.5 | 1.27 - 1.30 |"}},
			"headerQuote": map[string]any{"sourceId": "src-1-header", "lines": []string{"| widget | kubernetes |"}},
		},
		"evidence":   map[string]any{"state": "active", "reviewedAt": "2026-12-01T00:00:00Z", "validUntil": "2027-02-01T00:00:00Z", "sources": []any{source("src-1-header", 10), source("src-2-row", 12)}},
		"reasonCode": constraintengine.ReasonKubernetesWindowRow, "nextAction": "see the upstream-stated Kubernetes window for this project line",
	}
	document := map[string]any{"schema": constraintengine.RulesSchemaKubernetesWindow, "revision": "1", "policyId": "community-local", "policyDigest": "sha256:" + strings.Repeat("b", 64), "rules": []any{rule}}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := constraintengine.ParseRuleSet(raw, constraintengine.EmptyRegistry())
	if err != nil {
		t.Fatalf("window rules: %v", err)
	}
	return rules
}

func windowTestReport(t *testing.T, kind, currentK, proposedK string) Report {
	t.Helper()
	side := func(project, kubernetes string) string {
		return `{"components":[{"component":"` + windowTestWidget + `","version":"` + project + `","facts":[]},{"component":"pkg:github/kubernetes/kubernetes","version":"` + kubernetes + `","facts":[]}]}`
	}
	raw := `{"schema":"` + constraintengine.InputSchema + `","authority":"` + constraintengine.InputAuthority + `","current":` + side("3.5.0", currentK) + `,"proposed":` + side("3.5.0", proposedK) + `}`
	input, err := constraintengine.ParseInput([]byte(raw), constraintengine.EmptyRegistry())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	result, err := constraintengine.Evaluate(input, windowTestRules(t, kind), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := constraintengine.MarshalReport(result); err != nil {
		t.Fatalf("the window report must pass its own integrity gate: %v", err)
	}
	report := Report{
		Schema: "prufyx.io/cncf-source-check/v1alpha1", Project: "widget", Assessment: "UNKNOWN", KnowledgeOrigin: "embedded",
		SourceAuthority: "PACKAGED_MAINTAINER_REVIEWED_SOURCE_RULES_NOT_RUNTIME_PROOF", Check: result,
	}
	report.seal = &reportSeal{}
	raw2, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	report.digest = digest(raw2)
	return report
}

// A report whose claims are window claims exits UNKNOWN (11), never 0, in every
// state: inside the window, below the minimum (UNSUPPORTED), above the maximum.
func TestKubernetesWindowReportNeverExitsZero(t *testing.T) {
	cases := []struct {
		name, kind, current, proposed, status string
	}{
		{"inside the window", constraintengine.WindowKindSupported, "1.28.4", "1.30.0", constraintengine.StatusWithinStatedWindow},
		{"inside the window, upstream CI kind", constraintengine.WindowKindUpstreamTested, "1.28.4", "1.30.0", constraintengine.StatusWithinStatedWindow},
		{"below the minimum", constraintengine.WindowKindSupported, "1.28.4", "1.26.9", constraintengine.StatusUnsupported},
		{"above the maximum", constraintengine.WindowKindSupported, "1.28.4", "1.31.0", "UNKNOWN"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			report := windowTestReport(t, c.kind, c.current, c.proposed)
			var windowClaims int
			for _, claim := range report.Check.Claims {
				if claim.IsKubernetesWindow() && claim.KubernetesWindow != nil && claim.KubernetesWindow.Role == constraintengine.WindowRoleAnswer {
					windowClaims++
					if claim.Status != c.status {
						t.Fatalf("status %s, want %s", claim.Status, c.status)
					}
				}
				if claim.Status == "PASS" {
					t.Fatalf("a window claim is never PASS: %+v", claim)
				}
			}
			if windowClaims != 1 {
				t.Fatalf("want one answer claim, got %d", windowClaims)
			}
			if exit := ClaimExit(report); exit != 11 {
				t.Fatalf("a window report must exit 11 (UNKNOWN), got %d", exit)
			}
			if report.Check.Assessment != constraintengine.AssessmentUnknown {
				t.Fatalf("assessment %q", report.Check.Assessment)
			}
		})
	}
}

// The control that makes the test above meaningful: the exit of a report with
// no claim at all is 11 as well, so the test also pins that a window claim
// adds no way to 0.
func TestKubernetesWindowClaimCannotLiftAnExitToZero(t *testing.T) {
	report := windowTestReport(t, constraintengine.WindowKindSupported, "1.28.4", "1.30.0")
	// Whatever a consumer does with the claim's status, it is not a pass.
	for _, claim := range report.Check.Claims {
		if claim.IsVerdictNeutral() {
			t.Fatal("a window claim must not be verdict neutral: it would then be skipped and the exit would rest on nothing")
		}
	}
	if ClaimExit(report) == 0 {
		t.Fatal("exit 0")
	}
}

// A window claim beside a decided claim never lifts the exit and never lowers
// a blocker. The engine cannot put a window rule and another rule in one
// document, so the mixed report is the sealed report of the other rule with the
// window answer claim added: its integrity is then broken, which ClaimExit
// reads as a failure (3), never as 0. The controls show the same two reports
// alone exit 0 and 10, so the pins prove something.
func TestKubernetesWindowClaimBesideADecidedClaimNeverExitsZero(t *testing.T) {
	raw, err := os.ReadFile("../../examples/cncf/tekton-input.json")
	if err != nil {
		t.Fatal(err)
	}
	passed, err := Check("tekton", raw, reviewClock(t))
	if err != nil {
		t.Fatal(err)
	}
	if exit := ClaimExit(passed); exit != 0 {
		t.Fatalf("control: the plain report must exit 0, got %d", exit)
	}
	var blocked Report
	for _, vector := range reviewedVectors(t) {
		if vector.RuleID != "tekton.metrics-protocol-prometheus.1-10" {
			continue
		}
		for _, scenario := range vector.Cases {
			if scenario.Name == "old-key-only-blocked" {
				if blocked, err = Check("tekton", scenario.Input, reviewClock(t)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if exit := ClaimExit(blocked); exit != 10 {
		t.Fatalf("control: the blocked report must exit 10, got %d", exit)
	}
	window := windowTestReport(t, constraintengine.WindowKindSupported, "1.28.4", "1.30.0")
	mix := func(base Report) Report {
		out := base
		out.Check.Claims = append(append([]constraintengine.Claim(nil), base.Check.Claims...), window.Check.Claims...)
		return out
	}
	if exit := ClaimExit(mix(passed)); exit == 0 {
		t.Fatalf("a decided PASS plus a window claim must not exit 0, got %d", exit)
	}
	if exit := ClaimExit(mix(blocked)); exit == 0 {
		t.Fatalf("a blocker plus a window claim must not exit 0, got %d", exit)
	} else {
		t.Logf("blocker plus window claim exits %d (the blocker alone exits 10)", exit)
	}
}
