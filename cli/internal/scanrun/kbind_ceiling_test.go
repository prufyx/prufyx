// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const (
	kbindFact      = "component.kbind.custom_resource_versions_set"
	kbindComponent = "pkg:github/kbind-dev/kbind"
	kbindRuleID    = "kbind.crd-version-removal.synthetic.1-8-0-to-1-9-0"
	kbindDoc       = "apiVersion: kube-bind.io/v1alpha1\nkind: APIServiceExport\nmetadata:\n  name: widgets\n  namespace: tenant\n"
)

// kbindOlderRule is a test-only rule of line 1.9, the last kind of line below
// the ceiling of the kbind extractor target. It is never published.
var kbindOlderRule = `{"id":"` + kbindRuleID + `","operator":"forbid_set_member","subject":{"component":"` + kbindComponent + `","from":"1.8.0","to":"1.9.0"},` +
	`"setCondition":{"side":"proposed","component":"` + kbindComponent + `","factId":"` + kbindFact + `","members":["kube-bind.io/v1alpha1/APIServiceExport"]},` +
	`"evidence":{"state":"active","reviewedAt":"` + currentReviewed + `","validUntil":"` + currentUntil + `","sources":[{"id":"crd-1-9-0","url":"https://github.com/kbind-dev/kbind/blob/` + crdRevision + `/deploy/crd/kube-bind.io_apiserviceexports.yaml","revision":"` + crdRevision + `","contentDigest":"sha256:` + "0000000000000000000000000000000000000000000000000000000000000000" + `","startLine":1,"endLine":2}]},` +
	`"reasonCode":"CRD_VERSION_NOT_SERVED","nextAction":"change apiVersion of APIServiceExport before upgrading to 1.9.0"}`

// olderKbind is the embedded knowledge with one kbind rule of an older line.
type olderKbind struct {
	Knowledge
	rule cncfcheck.ScanRule
}

func (k olderKbind) Rules(project string) []cncfcheck.ScanRule {
	rules := k.Knowledge.Rules(project)
	if project == "kbind" {
		rules = append(rules, k.rule)
	}
	return rules
}

func (k olderKbind) Evaluate(policy cncfcheck.TrustPolicy, project string, facts []string, inputRaw []byte, now time.Time) (Evaluation, error) {
	evaluation, err := k.Knowledge.Evaluate(policy, project, facts, inputRaw, now)
	if err != nil || project != "kbind" {
		return evaluation, err
	}
	registry, err := constraintengine.NewCompiledRegistry([]constraintengine.FactDefinition{{ID: kbindFact, Component: kbindComponent, Type: constraintengine.FactSet}})
	if err != nil {
		return Evaluation{}, err
	}
	input, err := constraintengine.ParseInput(inputRaw, registry)
	if err != nil {
		return Evaluation{}, err
	}
	admitted := []json.RawMessage{json.RawMessage(kbindOlderRule)}
	schema, err := constraintengine.RulesSchemaFor(admitted)
	if err != nil {
		return Evaluation{}, err
	}
	document, _ := json.Marshal(map[string]any{"schema": schema, "revision": "synthetic-test", "policyId": "synthetic-test", "policyDigest": "sha256:" + strings.Repeat("0", 64), "rules": admitted})
	rules, err := constraintengine.ParseRuleSet(document, registry)
	if err != nil {
		return Evaluation{}, err
	}
	report, err := constraintengine.Evaluate(input, rules, now)
	if err != nil {
		return Evaluation{}, err
	}
	evaluation.Claims = append(evaluation.Claims, report.Claims...)
	if evaluation.EngineContractDigest == "" {
		evaluation.EngineContractDigest = report.EngineContractDigest
	}
	return evaluation, nil
}

func kbindScan(t *testing.T, knowledge Knowledge, from, to string) Result {
	t.Helper()
	_, paths := files(t, map[string]string{"kbind.yaml": kbindDoc})
	return mustScan(t, knowledge, append(append([]string{}, paths...), "--now", testNow, "--resource-scope-complete", "--from", "kbind="+from, "--to", "kbind="+to)...)
}

// requireKbindUnknown: UNKNOWN, no claim of any kind, and the missing
// evidence named for exactly the asked pair.
func requireKbindUnknown(t *testing.T, result Result, from, to string) {
	t.Helper()
	report := result.Report
	if result.Exit != 11 || report.Verdict == scanreport.VerdictPass || report.Verdict == scanreport.VerdictBlocked {
		t.Fatalf("%s -> %s: exit %d verdict %s", from, to, result.Exit, report.Verdict)
	}
	if len(report.Findings) != 0 || len(report.Passes) != 0 {
		t.Fatalf("%s -> %s: findings %+v passes %+v", from, to, report.Findings, report.Passes)
	}
	for _, path := range report.Paths {
		for _, hop := range path.Hops {
			if len(hop.Families) != 0 || hop.Attestation != nil || hop.Status == scanreport.HopCovered || hop.Status == scanreport.HopBlocked {
				t.Fatalf("%s -> %s: hop %+v", from, to, hop)
			}
		}
	}
	cr := crByName(t, report, "widgets")
	want := "no reviewed rule or line review decides"
	if cr.Status != scanreport.CRStatusNotEvaluated || cr.Reason != scanreport.CRPairNotCovered || cr.Verdict != "" ||
		!strings.Contains(cr.Next, want) || !strings.Contains(cr.Next, "kbind "+from+" -> "+to) {
		t.Fatalf("%s -> %s: custom resource %+v", from, to, cr)
	}
	if !hasComponentGap(report, "kbind", scanreport.ReasonComponentNotCovered, "only for custom-resource versions") {
		t.Fatalf("%s -> %s: gaps %v", from, to, gapReasons(report))
	}
}

var kbindCeilingPairs = [][2]string{{"1.9.0", "2.0.0"}, {"2.0.0", "2.1.0"}, {"2.0.0", "2.0.1"}}

// The embedded product answers UNKNOWN for a kbind upgrade that involves
// 2.0.0, naming the pair no reviewed rule or line review decides.
func TestScanKbindAtTheCeilingIsUnknown(t *testing.T) {
	t.Parallel()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range append([][2]string{{"0.8.0", "2.0.0"}}, kbindCeilingPairs...) {
		requireKbindUnknown(t, kbindScan(t, knowledge, p[0], p[1]), p[0], p[1])
	}
}

// A rule of an older kbind line never answers for 2.0.0.
func TestScanKbindOlderLineNeverAnswersAtTheCeiling(t *testing.T) {
	t.Parallel()
	embedded, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	rule, err := cncfcheck.NewScanRule("kbind", "kbind 1.9.0 no longer serves version v1alpha1 of APIServiceExport. Test only.", json.RawMessage(kbindOlderRule))
	if err != nil {
		t.Fatal(err)
	}
	knowledge := olderKbind{Knowledge: embedded, rule: rule}
	// The control: the test rule does decide its own pair.
	if own := kbindScan(t, knowledge, "1.8.0", "1.9.0"); own.Exit != 10 || len(own.Report.Findings) != 1 {
		t.Fatalf("control: exit %d findings %+v gaps %v", own.Exit, own.Report.Findings, gapReasons(own.Report))
	}
	for _, p := range kbindCeilingPairs {
		requireKbindUnknown(t, kbindScan(t, knowledge, p[0], p[1]), p[0], p[1])
	}
}

// The shipped knowledge holds no kbind rule or line review that reaches
// 2.0.0 while the extractor target stops below it.
func TestEmbeddedKbindKnowledgeStaysBelowTheCeiling(t *testing.T) {
	t.Parallel()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range knowledge.Rules("kbind") {
		for _, p := range kbindCeilingPairs {
			if rule.Scope.Transition.Match(p[0], p[1]) != constraintengine.MatchNone {
				t.Errorf("rule %s matches %s -> %s", rule.Scope.ID, p[0], p[1])
			}
		}
	}
	now, err := time.Parse(time.RFC3339, testNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"2.0", "2.1", "2.2", "3.0"} {
		if got := knowledge.AttestationsFor(kbindComponent, line, lineattest.FamilyCustomResourceVersions, now); len(got) != 0 {
			t.Errorf("line %s is reviewed: %+v", line, got)
		}
	}
}
