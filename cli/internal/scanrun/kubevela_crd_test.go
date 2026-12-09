// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The four KubeVela custom resources whose core.oam.dev/v1alpha2 version the
// 1.9 line no longer serves.
var kubevelaV1alpha2Docs = []string{
	"apiVersion: core.oam.dev/v1alpha2\nkind: Application\nmetadata:\n  name: web\n  namespace: apps\n",
	"apiVersion: core.oam.dev/v1alpha2\nkind: ApplicationRevision\nmetadata:\n  name: web-v1\n  namespace: apps\n",
	"apiVersion: core.oam.dev/v1alpha2\nkind: ComponentDefinition\nmetadata:\n  name: webservice\n  namespace: vela-system\n",
	"apiVersion: core.oam.dev/v1alpha2\nkind: TraitDefinition\nmetadata:\n  name: scaler\n  namespace: vela-system\n",
}

// The same objects at the version both lines serve.
var kubevelaV1beta1Docs = []string{
	"apiVersion: core.oam.dev/v1beta1\nkind: Application\nmetadata:\n  name: web\n  namespace: apps\n",
	"apiVersion: core.oam.dev/v1beta1\nkind: ApplicationRevision\nmetadata:\n  name: web-v1\n  namespace: apps\n",
	"apiVersion: core.oam.dev/v1beta1\nkind: ComponentDefinition\nmetadata:\n  name: webservice\n  namespace: vela-system\n",
	"apiVersion: core.oam.dev/v1beta1\nkind: TraitDefinition\nmetadata:\n  name: scaler\n  namespace: vela-system\n",
}

var kubevelaRemovalRuleIDs = []string{
	"kubevela.crd-version-removal.applicationrevisions-core-oam-dev.1-8-0-to-1-9-0",
	"kubevela.crd-version-removal.applications-core-oam-dev.1-8-0-to-1-9-0",
	"kubevela.crd-version-removal.componentdefinitions-core-oam-dev.1-8-0-to-1-9-0",
	"kubevela.crd-version-removal.traitdefinitions-core-oam-dev.1-8-0-to-1-9-0",
}

func kubevelaFindingIDs(report scanreport.Report) []string {
	var ids []string
	for _, f := range report.Findings {
		if f.Component == "kubevela" {
			ids = append(ids, f.RuleID)
		}
	}
	sort.Strings(ids)
	return ids
}

// A 1.8.x -> 1.9.x upgrade of a cluster that still holds the four v1alpha2
// kinds is decided by the shipped rules: BLOCKED, one located finding per
// kind, at the anchor pair and at patch releases inside both lines.
func TestScanShippedKubeVelaCRDRemovalBlocks(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{})
	for _, pair := range [][2]string{{"1.8.0", "1.9.0"}, {"1.8.2", "1.9.13"}} {
		for _, scope := range [][]string{{"--resource-scope-complete"}, nil} {
			result := crdScan(t, knowledge, kubevelaV1alpha2Docs, append([]string{"--from", "kubevela=" + pair[0], "--to", "kubevela=" + pair[1]}, scope...)...)
			report := result.Report
			if result.Exit != 10 || report.Verdict != scanreport.VerdictBlocked {
				t.Fatalf("%v scope %v: exit %d verdict %s findings %+v gaps %v", pair, scope, result.Exit, report.Verdict, report.Findings, gapReasons(report))
			}
			if got := kubevelaFindingIDs(report); strings.Join(got, "\n") != strings.Join(kubevelaRemovalRuleIDs, "\n") || len(report.Findings) != len(kubevelaRemovalRuleIDs) {
				t.Fatalf("%v scope %v: findings %v", pair, scope, got)
			}
			for _, f := range report.Findings {
				if len(f.Locations) != 1 || len(f.Citations) == 0 || f.Fix == "" {
					t.Fatalf("%v: finding %+v", pair, f)
				}
				if l := f.Locations[0]; !strings.Contains(f.RuleID, strings.ToLower(l.Kind)+"s-core-oam-dev") {
					t.Fatalf("%v: finding %s located at %+v", pair, f.RuleID, l)
				}
			}
		}
	}
}

// The rules never turn into safety: the served v1beta1 objects on the same
// upgrade get no finding and no PASS; the answer stays UNKNOWN.
func TestScanShippedKubeVelaCRDRemovalServedIsNotPass(t *testing.T) {
	t.Parallel()
	result := crdScan(t, newKnowledge(t, knowledgeOptions{}), kubevelaV1beta1Docs, "--from", "kubevela=1.8.2", "--to", "kubevela=1.9.13", "--resource-scope-complete")
	report := result.Report
	if result.Exit != 11 || report.Verdict == scanreport.VerdictPass || len(report.Findings) != 0 {
		t.Fatalf("exit %d verdict %s findings %+v", result.Exit, report.Verdict, report.Findings)
	}
}

// Transitions outside the rules' ranges stay UNKNOWN for the same v1alpha2
// objects: 1.7 -> 1.8 (the extractor withholds that pair: EnvBinding leaves
// the listed paths, a removal cannot be told from a move) and 1.9 -> 1.10
// (the rules do not reach past the 1.9 line).
func TestScanShippedKubeVelaCRDRemovalOutsideRangeIsUnknown(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{})
	for _, pair := range [][2]string{{"1.7.7", "1.8.2"}, {"1.7.0", "1.8.0"}, {"1.9.13", "1.10.0"}} {
		result := crdScan(t, knowledge, kubevelaV1alpha2Docs, "--from", "kubevela="+pair[0], "--to", "kubevela="+pair[1], "--resource-scope-complete")
		report := result.Report
		if result.Exit != 11 || report.Verdict == scanreport.VerdictPass || report.Verdict == scanreport.VerdictBlocked || len(report.Findings) != 0 || len(report.Passes) != 0 {
			t.Fatalf("%v: exit %d verdict %s findings %+v passes %+v", pair, result.Exit, report.Verdict, report.Findings, report.Passes)
		}
	}
}
