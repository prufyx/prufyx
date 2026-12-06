// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// offAnchorRangedRule is a synthetic Kubernetes rule that passes on every pair
// of its range: it needs only a Kubernetes version of at least 1.0.0.
func offAnchorRangedRule(id, fromLine, fromNext, toLine, toNext string) string {
	bound := func(name, basis string) string {
		return `{"bound":"` + name + `","basis":"` + basis + `","sourceId":"kubernetes-website-version-skew-upgrade-order"}`
	}
	return `{"id":"` + id + `","operator":"require_component_version","subject":{"component":"pkg:github/kubernetes/kubernetes","from":"` + fromLine + `.0","to":"` + toLine + `.0"},` +
		`"range":{"from":{"gte":"` + fromLine + `.0","lt":"` + fromNext + `.0"},"to":{"gte":"` + toLine + `.0","lt":"` + toNext + `.0"},"bounds":[` +
		bound("from.gte", "UPGRADE_FROM_SERIES") + `,` + bound("from.lt", "UPGRADE_FROM_SERIES") + `,` + bound("to.gte", "TARGET_SERIES") + `,` + bound("to.lt", "TARGET_SERIES") + `]},` +
		`"dependency":{"side":"proposed","component":"pkg:github/kubernetes/kubernetes","comparison":"gte","version":"1.0.0"},` +
		`"evidence":{"state":"active",` + currentWindow + `,"sources":[` + skewSource + `]},` +
		`"reasonCode":"REVIEWED_SOURCE_CONSTRAINT","nextAction":"synthetic test-only action"}`
}

// offAnchorGap reports a not-decided gap that names id on a hop of the wanted
// kind.
func offAnchorGap(report scanreport.Report, id string, whole bool) bool {
	for _, gap := range report.Gaps {
		if gap.Reason == scanreport.ReasonRuleNotDecided && strings.Contains(gap.Detail, id) && strings.Contains(gap.Detail, offAnchorReason) && gap.Hop != nil && gap.Hop.WholeUpgrade == whole {
			return true
		}
	}
	return false
}

// TestScanOffAnchorKubernetesHop: a rule left unreviewed inside a matched
// range keeps its hop from covered, so the scan does not pass.
func TestScanOffAnchorKubernetesHop(t *testing.T) {
	t.Parallel()
	const (
		rangedID  = "kubernetes.synthetic-off-anchor-ranged.1-24-0-to-1-25-0"
		siblingID = "kubernetes.synthetic-off-anchor-sibling.1-24-0-to-1-25-0"
	)
	ranged := offAnchorRangedRule(rangedID, "1.24", "1.25", "1.25", "1.26")
	sibling := verdictRule(siblingID, "1.24.0", "1.25.0", "", "component.kubernetes.synthetic_off_anchor")
	_, paths := files(t, map[string]string{"applyset.yaml": cronjobV1})
	command := args(paths, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4")
	base := mustScan(t, newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current", unchecked: true, synthetic: []string{ranged}}), command...)
	if base.Exit != scanreport.ExitPass {
		t.Fatalf("without the sibling: exit %d gaps %v", base.Exit, gapReasons(base.Report))
	}
	result := mustScan(t, newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current", unchecked: true, synthetic: []string{ranged, sibling}}), command...)
	if result.Exit != scanreport.ExitUnknown || !offAnchorGap(result.Report, siblingID, false) {
		t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
	}
	hop := result.Report.Paths[0].Hops[0]
	if hop.Status != scanreport.HopPartial || !slices.Contains(hop.Reasons, scanreport.ReasonRuleNotDecided) {
		t.Fatalf("hop %+v", hop)
	}
}

// TestScanOffAnchorKubernetesWholeUpgrade: the end-to-end evaluation names the
// rule too.
func TestScanOffAnchorKubernetesWholeUpgrade(t *testing.T) {
	t.Parallel()
	const (
		rangedID  = "kubernetes.synthetic-off-anchor-whole-ranged.1-24-0-to-1-30-0"
		siblingID = "kubernetes.synthetic-off-anchor-whole-sibling.1-24-0-to-1-30-0"
	)
	ranged := offAnchorRangedRule(rangedID, "1.24", "1.25", "1.30", "1.31")
	sibling := verdictRule(siblingID, "1.24.0", "1.30.0", "", "component.kubernetes.synthetic_off_anchor")
	_, paths := files(t, map[string]string{"applyset.yaml": cronjobV1})
	command := args(paths, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4")
	base := mustScan(t, newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current", unchecked: true, synthetic: []string{ranged}}), command...)
	if offAnchorGap(base.Report, siblingID, true) || base.Exit != scanreport.ExitPass {
		t.Fatalf("without the sibling: exit %d gaps %v", base.Exit, gapReasons(base.Report))
	}
	result := mustScan(t, newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current", unchecked: true, synthetic: []string{ranged, sibling}}), command...)
	if result.Exit != scanreport.ExitUnknown || !offAnchorGap(result.Report, siblingID, true) {
		t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
	}
}

// TestScanOffAnchorCustomResources: a custom-resource rule anchored inside a
// matched range is a named gap of the hop.
func TestScanOffAnchorCustomResources(t *testing.T) {
	t.Parallel()
	const siblingID = "strimzi.synthetic-off-anchor.kafkatopics.0-51-0-to-1-0-0"
	bound := func(name, basis string) string {
		return `{"bound":"` + name + `","basis":"` + basis + `","sourceId":"crd-1-0-0"}`
	}
	ranged := strings.Replace(crdRule, `"setCondition"`, `"range":{"from":{"gte":"0.51.0","lt":"0.52.0"},"to":{"gte":"1.0.0","lt":"1.1.0"},"bounds":[`+
		bound("from.gte", "UPGRADE_FROM_SERIES")+`,`+bound("from.lt", "UPGRADE_FROM_SERIES")+`,`+bound("to.gte", "TARGET_SERIES")+`,`+bound("to.lt", "TARGET_SERIES")+`]},"setCondition"`, 1)
	sibling := strings.NewReplacer(crdRuleID, siblingID, `v1beta2/Kafka"]`, `v1beta2/KafkaTopic"]`).Replace(crdRule)
	for name, pair := range map[string][2]string{"off the anchors": {"0.51.1", "1.0.1"}, "sibling anchored elsewhere": {"0.51.0", "1.0.0"}} {
		other := sibling
		if name == "sibling anchored elsewhere" {
			other = strings.Replace(sibling, `"from":"0.51.0","to":"1.0.0"`, `"from":"0.51.0","to":"1.0.1"`, 1)
		}
		command := []string{"--from", "strimzi=" + pair[0], "--to", "strimzi=" + pair[1], "--resource-scope-complete"}
		base := crdScan(t, newCRDKnowledge(t, ranged), []string{settingsDoc, kafkaV1Doc}, command...)
		if offAnchorGap(base.Report, siblingID, false) {
			t.Fatalf("%s, without the sibling: %v", name, gapReasons(base.Report))
		}
		result := crdScan(t, newCRDKnowledge(t, ranged, other), []string{settingsDoc, kafkaV1Doc}, command...)
		if result.Exit != scanreport.ExitUnknown || !offAnchorGap(result.Report, siblingID, false) {
			t.Fatalf("%s: exit %d gaps %v", name, result.Exit, gapReasons(result.Report))
		}
		hop := strimziHop(t, result.Report)
		if hop.Status != scanreport.HopPartial || !slices.Contains(hop.Reasons, scanreport.ReasonRuleNotDecided) {
			t.Fatalf("%s: hop %+v", name, hop)
		}
		for _, family := range hop.Families {
			if family.Status == scanreport.FamilyPass {
				t.Fatalf("%s: family passed %+v", name, family)
			}
		}
	}
}
