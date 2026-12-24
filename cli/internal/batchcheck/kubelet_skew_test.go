// SPDX-License-Identifier: AGPL-3.0-only

package batchcheck

import (
	"path/filepath"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
)

// TestEvaluateAppliesKubeletSkewStatement: a batch item answers as check cncf
// --input does. A Kubernetes input that states nothing about the kubelet skew
// is never PASS, and one that declares it unsupported is BLOCKED.
func TestEvaluateAppliesKubeletSkewStatement(t *testing.T) {
	t.Parallel()
	const skew = "component.kubernetes.kubelet_version_skew_unsupported_for_target"
	removed := boolFact("component.kubernetes.flowcontrol_v1beta3_removed_gvk_present", false)
	for _, row := range []struct {
		name, outcome string
		exit          int
		facts         []any
	}{
		{"not stated", "UNKNOWN", 11, []any{removed}},
		{"declared supported", "PASS", 0, []any{removed, boolFact(skew, false)}},
		{"declared unsupported", "BLOCKED", 10, []any{removed, boolFact(skew, true)}},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeBatchFile(t, filepath.Join(root, "input.json"), canonical("pkg:github/kubernetes/kubernetes", "1.31.0", "1.32.0", []any{}, row.facts))
			plan := Plan{Schema: PlanSchema, Authority: PlanAuthority, Knowledge: KnowledgeSelection{Mode: "embedded_only"}, Items: []Item{{ID: "k", Kind: "cncf", Project: "kubernetes", From: "1.31.0", To: "1.32.0", InputPath: "input.json"}}}
			report, exit, err := Evaluate(writeBatchFile(t, filepath.Join(root, "plan.json"), plan), root, supersedeids.Clock())
			if err != nil || len(report.Items) != 1 || exit != row.exit || report.Items[0].Outcome != row.outcome {
				t.Fatalf("exit=%d report=%+v err=%v", exit, report, err)
			}
		})
	}
}
