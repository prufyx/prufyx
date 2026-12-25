// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const (
	lowerKindRuleID = "strimzi.crd-version-removal.kafkaquotas-kafka-strimzi-io.0-51-0-to-1-0-0"
	lowerKindDoc    = "apiVersion: kafka.strimzi.io/v1beta2\nkind: kafkaquota\nmetadata:\n  name: limits\n  namespace: kafka\n"
)

// lowerKindRule is a test-only rule on a kind that starts with a lower-case
// letter. It is never published.
var lowerKindRule = strings.NewReplacer(crdRuleID, lowerKindRuleID, "kafka.strimzi.io/v1beta2/Kafka", "kafka.strimzi.io/v1beta2/kafkaquota").Replace(crdRule)

var lowerKindArgs = []string{"--from", "strimzi=0.51.0", "--to", "strimzi=1.0.0", "--resource-scope-complete"}

func assertNoAnswer(t *testing.T, result Result) {
	t.Helper()
	report := result.Report
	if result.Exit != 11 || report.Verdict != scanreport.VerdictUnknown || len(report.Passes) != 0 || len(report.Findings) != 0 {
		t.Fatalf("exit %d verdict %s passes %+v findings %+v gaps %v", result.Exit, report.Verdict, report.Passes, report.Findings, gapReasons(report))
	}
	if hop := strimziHop(t, report); hop.Status != scanreport.HopPartial {
		t.Fatalf("hop %+v", hop)
	}
	if !hasComponentGap(report, "strimzi", scanreport.ReasonDocumentsNotEvaluated, "") {
		t.Fatalf("gaps %v", gapReasons(report))
	}
}

// The reader of a user's manifests does not read an object of a lower-case
// kind: a rule about that kind answers UNKNOWN, never BLOCKED or a pass, and
// the object is listed as not evaluated.
func TestScanRuleOnLowerCaseKindWithItsObjectIsUnknown(t *testing.T) {
	t.Parallel()
	knowledge := newCRDKnowledge(t, lowerKindRule)
	result := crdScan(t, knowledge, []string{settingsDoc, lowerKindDoc}, lowerKindArgs...)
	assertNoAnswer(t, result)
	cr := crByName(t, result.Report, "limits")
	if cr.Kind != "kafkaquota" || cr.Status != scanreport.CRStatusNotEvaluated || cr.Verdict != "" || cr.Reason == "" || cr.Next == "" {
		t.Fatalf("custom resource %+v", cr)
	}
	// Without the object the same rule decides: it is the object that stops
	// the answer, not a rule that never runs.
	control := crdScan(t, knowledge, []string{settingsDoc, kafkaV1Doc}, lowerKindArgs...)
	if len(control.Report.Passes) != 1 || control.Report.Passes[0].RuleID != lowerKindRuleID {
		t.Fatalf("control passes %+v gaps %v", control.Report.Passes, gapReasons(control.Report))
	}
}

// One object of a lower-case kind makes the set incomplete for every project
// of the scan, not only for the project that owns its group.
func TestScanLowerCaseKindOfAnotherProjectStopsThePass(t *testing.T) {
	t.Parallel()
	knowledge := newCRDKnowledge(t)
	doc := func(kind string) string {
		return "apiVersion: cert-manager.io/v1\nkind: " + kind + "\nmetadata:\n  name: other\n  namespace: kafka\n"
	}
	control := crdScan(t, knowledge, []string{kafkaV1Doc, doc("Certificate")}, lowerKindArgs...)
	if len(control.Report.Passes) != 1 || control.Report.Passes[0].RuleID != crdRuleID {
		t.Fatalf("control passes %+v gaps %v", control.Report.Passes, gapReasons(control.Report))
	}
	assertNoAnswer(t, crdScan(t, knowledge, []string{kafkaV1Doc, doc("certificate")}, lowerKindArgs...))
	// A removed version that was read still blocks.
	blocked := crdScan(t, knowledge, []string{kafkaV1beta2Doc, doc("certificate")}, lowerKindArgs...)
	if blocked.Exit != 10 || len(blocked.Report.Findings) != 1 || blocked.Report.Findings[0].RuleID != crdRuleID || len(blocked.Report.Passes) != 0 {
		t.Fatalf("exit %d findings %+v passes %+v", blocked.Exit, blocked.Report.Findings, blocked.Report.Passes)
	}
}
