// SPDX-License-Identifier: AGPL-3.0-only

package humanreport

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

func windowClaim(id, status, reason, role string) constraintengine.Claim {
	return constraintengine.Claim{
		RuleID: id, Status: status, ReasonCode: reason, Operator: constraintengine.OperatorKubernetesWindow,
		NextAction: "see the upstream-stated Kubernetes window for this project line",
		KubernetesWindow: &constraintengine.KubernetesWindowMatch{
			Role: role, StatementKind: constraintengine.WindowKindSupported, Line: "3.5", PatchFrom: "3.5.0",
			KMin: "1.27", KMax: "1.30", ProposedProject: "3.5.0", ProposedKubernetes: "1.30.0",
		},
	}
}

// A window report prints the upstream statement, labelled, under an UNKNOWN
// headline: never a pass headline, never a passed count, never "safe".
func TestWindowClaimIsPrintedLabelledAndNeverAsAPass(t *testing.T) {
	t.Parallel()
	claims := []constraintengine.Claim{windowClaim("widget-3-5", constraintengine.StatusWithinStatedWindow, constraintengine.ReasonKWithinWindow, constraintengine.WindowRoleAnswer)}
	out := render(t, Input{Exit: 11, Project: "widget", Claims: claims})
	if !strings.HasPrefix(out, "UNKNOWN  0 must fix · 1 undecided     ") {
		t.Fatalf("headline:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "kubernetes window 3.5") && !strings.Contains(line, constraintengine.KubernetesWindowLabel) {
			t.Fatalf("a window line without the label: %q", line)
		}
	}
	for _, want := range []string{"kubernetes window 3.5", "inside the stated window", constraintengine.KubernetesWindowLabel} {
		if !strings.Contains(out, want) {
			t.Fatalf("the report must contain %q:\n%s", want, out)
		}
	}
	for _, banned := range []string{"PASS (scoped)", "passed", "safe", "verified"} {
		if strings.Contains(out, banned) {
			t.Fatalf("the report says %q:\n%s", banned, out)
		}
	}
	// -v lists the same lines under the rule too.
	if verbose := render(t, Input{Exit: 11, Project: "widget", Claims: claims, Verbose: true}); !strings.Contains(verbose, constraintengine.KubernetesWindowLabel) {
		t.Fatalf("verbose report:\n%s", verbose)
	}
}

// A row that is not the answer for the proposed state prints no window line,
// and a claim that is not a window claim prints exactly what it printed before.
func TestWindowClaimNotSelectedPrintsNothingAndOtherClaimsAreUnchanged(t *testing.T) {
	t.Parallel()
	notSelected := windowClaim("widget-3-4", "UNKNOWN", constraintengine.ReasonKRowNotSelected, constraintengine.WindowRoleNotSelected)
	out := render(t, Input{Exit: 11, Project: "widget", Claims: []constraintengine.Claim{notSelected}})
	if strings.Contains(out, "kubernetes window 3.5") || strings.Contains(out, constraintengine.KubernetesWindowLabel) {
		t.Fatalf("a row that is not selected must print no window line:\n%s", out)
	}
	plain := render(t, Input{Exit: 11, Project: "p", Claims: []constraintengine.Claim{claim("b", "UNKNOWN", "RULE_FACT_UNAVAILABLE", "y")}})
	if strings.Contains(plain, "kubernetes window") {
		t.Fatalf("a plain claim must not print a window line:\n%s", plain)
	}
}
