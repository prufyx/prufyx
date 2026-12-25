// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The step of KEDA 2.18 that drops the `type` setting of the cpu scaler: the
// family line is about custom-resource versions only, and says so.
func TestScanKedaScalerStepSaysThePathIsNotChecked(t *testing.T) {
	t.Parallel()
	const doc = "apiVersion: keda.sh/v1alpha1\nkind: ScaledObject\nmetadata:\n  name: worker\n  namespace: apps\nspec:\n  scaleTargetRef:\n    name: worker\n  triggers:\n    - type: cpu\n      metadata:\n        type: Utilization\n        value: \"50\"\n"
	result, _ := passLimitScan(t, doc, "keda", "2.17.0", "2.18.0")
	if result.Exit != 11 || result.Report.Verdict != scanreport.VerdictUnknown {
		t.Fatalf("verdict %s exit %d", result.Report.Verdict, result.Exit)
	}
	for surface, rendered := range map[string]string{
		"text":     string(scanreport.Human(result.Report, scanreport.HumanOptions{})),
		"markdown": string(scanreport.Markdown(result.Report, scanreport.MarkdownOptions{})),
	} {
		lines := summaryLines(rendered)
		if len(lines) == 0 {
			t.Fatalf("%s has no summary line:\n%s", surface, rendered)
		}
		for _, line := range lines {
			if !strings.Contains(line, scanreport.PathNotChecked) {
				t.Errorf("%s line lacks the words: %s", surface, line)
			}
		}
	}
}

// Where an upstream order limit checks the step, its lines do not say that the
// upgrade path was not checked; everywhere else they still do.
func TestPathWordsWhereAnOrderLimitChecksTheStep(t *testing.T) {
	t.Parallel()
	const cilium = "pkg:github/cilium/cilium"
	for _, test := range []struct {
		component, from, to string
		said                bool
	}{
		{cilium, "1.18.14", "1.19.1", false},
		{cilium, "1.18.14", "1.20.0", true}, // the limit is about 1.19 only
		{cilium, "1.17.0", "1.19.1", true},  // the step breaks the limit
		{"pkg:github/strimzi/strimzi-kafka-operator", "0.50.0", "0.51.0", true},
	} {
		hop := scanreport.Hop{Index: 1, From: scanreport.Endpoint{Version: test.from}, To: scanreport.Endpoint{Version: test.to},
			Families: []scanreport.FamilyResult{{Status: scanreport.FamilyPass, Scope: "scope"}}}
		jump := scanreport.Jump{Status: scanreport.JumpStepwisePass, Scope: scanreport.JumpScope,
			Hops: []scanreport.JumpHop{{Index: 1, From: test.from, To: test.to, Status: scanreport.JumpHopPass}}}
		path := scanreport.Path{Component: "x", From: test.from, To: test.to, Hops: []scanreport.Hop{hop}, Jump: &jump}
		markUncheckedPath(&path, test.component)
		lines := scanreport.JumpLines(path.Component, path.From, path.To, *path.Jump)
		for what, got := range map[string]bool{
			"family scope": strings.HasPrefix(path.Hops[0].Families[0].Scope, scanreport.PathNotChecked),
			"jump line":    strings.Contains(lines[0], scanreport.PathNotChecked),
			"hop row":      strings.Contains(lines[1], scanreport.PathNotChecked),
		} {
			if got != test.said {
				t.Errorf("%s %s -> %s: %s says the words %v, want %v", test.component, test.from, test.to, what, got, test.said)
			}
		}
	}
}
