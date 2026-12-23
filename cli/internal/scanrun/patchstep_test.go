// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The patch step: an upgrade inside one reviewed release line. The records
// here are test only and never published.

const patchSentence = "strimzi application version 0.51.0 to 0.51.1 (patch step inside 0.51): " +
	"every custom-resource version (group/version/Kind) that the project's own CustomResourceDefinitions serve at 0.51.0, " +
	"in the install paths Prufyx reviewed in its repository, is also served there at 0.51.1. " +
	"Your manifests were not judged by this line. " +
	"Not checked: schemas, conversion, stored versions (a version that is listed but not served may be gone), " +
	"defaults, flags, behaviour, images, charts, other projects' CustomResourceDefinitions or anything else about the project."

var patchArgs = []string{"--from", "strimzi=0.51.0", "--to", "strimzi=0.51.1", "--resource-scope-complete"}

func patchAttestation(ids ...string) lineattest.LineAttestation {
	a := crdLineAttestation(constraintengine.BasisMechanical, ids...)
	a.Releases.To = []lineattest.Release{{Version: "0.51.0", Commit: strings.Repeat("3", 40)}, {Version: "0.51.1", Commit: strings.Repeat("4", 40)}, {Version: "0.51.3", Commit: strings.Repeat("5", 40)}}
	a.Evidence.Extractor.Version = "2.17.0"
	if err := a.Validate(); err != nil {
		panic(err)
	}
	return a
}

func patchSteps(report scanreport.Report) []scanreport.PatchStep {
	var out []scanreport.PatchStep
	for _, path := range report.Paths {
		for _, hop := range path.Hops {
			if hop.PatchStep != nil {
				out = append(out, *hop.PatchStep)
			}
		}
	}
	return out
}

func requireNoPatchStep(t *testing.T, result Result) {
	t.Helper()
	if steps := patchSteps(result.Report); len(steps) != 0 {
		t.Fatalf("patch step %+v", steps)
	}
	for _, rendered := range [][]byte{
		scanreport.Human(result.Report, scanreport.HumanOptions{}),
		scanreport.Markdown(result.Report, scanreport.MarkdownOptions{}),
	} {
		if strings.Contains(string(rendered), "patch step inside") {
			t.Fatalf("output gives a patch step:\n%s", rendered)
		}
	}
}

func TestScanPatchStep(t *testing.T) {
	t.Parallel()
	att := patchAttestation()
	result := crdScan(t, newAttestedCRD(t, &att), []string{settingsDoc, kafkaV1Doc}, patchArgs...)
	requireNeverCovered(t, result)
	hop := strimziHop(t, result.Report)
	steps := patchSteps(result.Report)
	if result.Exit != 11 || len(steps) != 1 || len(hop.Families) != 0 || hop.Status != scanreport.HopNoData ||
		len(result.Report.Passes) != 0 || len(result.Report.Findings) != 0 || len(result.Report.Gaps) != 1 || result.Report.Paths[0].Jump != nil {
		t.Fatalf("exit %d hop %+v gaps %v", result.Exit, hop, gapReasons(result.Report))
	}
	if s := steps[0]; s.Line != "0.51" || s.Family != lineattest.FamilyCustomResourceVersions || s.Basis != "mechanical" || s.Statement != patchSentence {
		t.Fatalf("patch step %+v", s)
	}
	// The line judges no manifest.
	for _, cr := range result.Report.CustomResources {
		if cr.Status != scanreport.CRStatusNotEvaluated || cr.Verdict != "" {
			t.Fatalf("custom resource %+v", cr)
		}
	}
	human := string(scanreport.Human(result.Report, scanreport.HumanOptions{}))
	if !strings.Contains(human, "\n  "+patchSentence+"\n") || strings.Contains(human, "PASS within") {
		t.Fatalf("human:\n%s", human)
	}
	for _, banned := range []string{"safe", "no changes", "compatible"} {
		if strings.Contains(strings.ToLower(human), banned) {
			t.Fatalf("human output says %q:\n%s", banned, human)
		}
	}
	md := string(scanreport.Markdown(result.Report, scanreport.MarkdownOptions{}))
	if !strings.Contains(md, "## PATCH STEPS (1)") || !strings.Contains(md, "patch step inside 0.51") {
		t.Fatalf("markdown:\n%s", md)
	}
	raw, err := scanreport.MarshalJSON(result.Report)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scanreport.DecodeJSON(raw); err != nil || !strings.Contains(string(raw), `"patchStep":{"family":"crd.custom_resource_versions","line":"0.51","basis":"mechanical","statement":"strimzi application version 0.51.0 to 0.51.1 `) {
		t.Fatalf("json %v %s", err, raw)
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	schema := readSchema(t)
	conform(t, schema, schema, value, "patch step")
}

// The extractor floor is compared as numbers.
func TestScanPatchStepExtractorVersionsAccepted(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"2.17.0", "2.17.1", "2.21.0", "2.100.0"} {
		t.Run(version, func(t *testing.T) {
			att := patchAttestation()
			att.Evidence.Extractor.Version = version
			result := crdScan(t, newAttestedCRD(t, &att), []string{kafkaV1Doc}, patchArgs...)
			if len(patchSteps(result.Report)) != 1 || result.Exit != 11 {
				t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
			}
		})
	}
}

func TestScanPatchStepRefusedRecord(t *testing.T) {
	t.Parallel()
	cases := map[string]func(a *lineattest.LineAttestation){
		"below the floor":       func(a *lineattest.LineAttestation) { a.Evidence.Extractor.Version = "2.16.9" },
		"floor read as text":    func(a *lineattest.LineAttestation) { a.Evidence.Extractor.Version = "2.9.0" },
		"other major version":   func(a *lineattest.LineAttestation) { a.Evidence.Extractor.Version = "3.17.0" },
		"version of two parts":  func(a *lineattest.LineAttestation) { a.Evidence.Extractor.Version = "2.17" },
		"version with a prefix": func(a *lineattest.LineAttestation) { a.Evidence.Extractor.Version = "v2.17.0" },
		"version with a suffix": func(a *lineattest.LineAttestation) { a.Evidence.Extractor.Version = "2.17.0-rc.1" },
		"leading zero":          func(a *lineattest.LineAttestation) { a.Evidence.Extractor.Version = "2.017.0" },
		"other extractor":       func(a *lineattest.LineAttestation) { a.Evidence.Extractor.ID = "k8s.served-api-removal" },
		"extractor prefix only": func(a *lineattest.LineAttestation) { a.Evidence.Extractor.ID = "crd.version-removal." },
		"no extractor":          func(a *lineattest.LineAttestation) { a.Evidence.Extractor = nil },
		"reviewed basis":        func(a *lineattest.LineAttestation) { a.Evidence.Basis = constraintengine.BasisReviewed },
		"stale record":          func(a *lineattest.LineAttestation) { a.Evidence.ValidUntil = lapsedUntil },
		"install profiles":      func(a *lineattest.LineAttestation) { a.InstallProfiles = []lineattest.InstallProfile{{}} },
		"listed rule unknown":   func(a *lineattest.LineAttestation) { a.RuleIDs = []string{"strimzi.not-a-rule"} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			att := patchAttestation()
			change(&att)
			result := crdScan(t, newAttestedCRD(t, &att), []string{kafkaV1Doc}, patchArgs...)
			requireNeverCovered(t, result)
			requireNoPatchStep(t, result)
			if result.Exit != 11 || !hasComponentGap(result.Report, "strimzi", scanreport.ReasonLineNotAttested, "no patch-step answer is given") {
				t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
			}
		})
	}
}

func TestScanPatchStepRefusedInput(t *testing.T) {
	t.Parallel()
	att := patchAttestation()
	scan := func(from, to string, extra ...string) []string {
		return append([]string{"--from", "strimzi=" + from, "--to", "strimzi=" + to}, extra...)
	}
	complete := "--resource-scope-complete"
	cases := map[string]struct {
		docs []string
		args []string
	}{
		"earlier release not listed": {[]string{kafkaV1Doc}, scan("0.51.2", "0.51.3", complete)},
		"later release not listed":   {[]string{kafkaV1Doc}, scan("0.51.0", "0.51.4", complete)},
		"downgrade":                  {[]string{kafkaV1Doc}, scan("0.51.1", "0.51.0", complete)},
		"same release":               {[]string{kafkaV1Doc}, scan("0.51.1", "0.51.1", complete)},
		"no record for the line":     {[]string{kafkaV1Doc}, scan("0.52.0", "0.52.1", complete)},
		"basis left out":             {[]string{kafkaV1Doc}, scan("0.51.0", "0.51.1", complete, "--require-basis", "reviewed")},
		"scope not declared":         {[]string{kafkaV1Doc}, scan("0.51.0", "0.51.1")},
		"unowned group":              {[]string{kafkaV1Doc, unownedGroupDoc}, scan("0.51.0", "0.51.1", complete)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			result := crdScan(t, newAttestedCRD(t, &att), tc.docs, tc.args...)
			requireNoPatchStep(t, result)
			if result.Exit != 11 {
				t.Fatalf("exit %d", result.Exit)
			}
		})
	}
}

// patchRule is crdLineRule moved to the pair 0.51.0 -> 0.51.1, without a range.
var patchRule = `{"id":"strimzi.synthetic-patch","operator":"forbid_set_member","subject":{"component":"` + crdComponent + `","from":"0.51.0","to":"0.51.1"},` +
	`"setCondition":{"side":"proposed","component":"` + crdComponent + `","factId":"` + crdSetFact + `","members":["kafka.strimzi.io/v1beta2/KafkaTopic"]},` +
	`"evidence":{"state":"active",` + currentWindow + `,"sources":[{"id":"crd-0-51-0","url":"https://github.com/strimzi/strimzi-kafka-operator/blob/` + crdRevision + `/install/cluster-operator/043-Crd-kafkatopic.yaml","revision":"` + crdRevision + `","contentDigest":"sha256:` + "0000000000000000000000000000000000000000000000000000000000000000" + `","startLine":1,"endLine":2}]},` +
	`"reasonCode":"CRD_VERSION_NOT_SERVED","nextAction":"check KafkaTopic objects"}`

// Every rule of the project that overlaps the pair refuses the line, whatever
// its kind and whether or not scan judges it.
func TestScanPatchStepRefusedByOverlappingRule(t *testing.T) {
	t.Parallel()
	lead := strings.NewReplacer(`"from":"0.51.0","to":"1.0.0"`, `"from":"0.51.0","to":"0.51.1"`).Replace(crdLeadRule)
	cases := map[string]struct {
		raw    string
		change func(r *cncfcheck.ScanRule)
		extra  []string
	}{
		"verdict rule":                {patchRule, nil, nil},
		"lead":                        {lead, nil, nil},
		"lead the trust policy omits": {lead, nil, []string{"--require-basis", "mechanical"}},
		"notice":                      {patchRule, func(r *cncfcheck.ScanRule) { r.Notice = true }, nil},
		"rule over another fact":      {patchRule, func(r *cncfcheck.ScanRule) { r.Facts = []string{"component.strimzi.other"} }, nil},
		"rule of another component":   {patchRule, func(r *cncfcheck.ScanRule) { r.Scope.Component = "pkg:github/example/other" }, nil},
		"crossing inside the patch run": {patchRule, func(r *cncfcheck.ScanRule) {
			r.Scope.Transition = constraintengine.RuleTransition{Component: crdComponent, From: "0.50.0", To: "0.52.0", Crossing: &constraintengine.CrossingSpec{
				Change: constraintengine.CrossingChange{Version: "0.51.1"}, Horizon: constraintengine.CrossingHorizon{Lt: "0.53.0"}}}
		}, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			att := patchAttestation()
			k := newAttestedCRD(t, &att, tc.raw)
			if tc.change != nil {
				tc.change(&k.crdKnowledge.rules[0])
				k.crdKnowledge.unevaluated = map[string]bool{k.crdKnowledge.rules[0].Scope.ID: true}
			}
			result := crdScan(t, k, []string{kafkaV1Doc}, append(append([]string{}, patchArgs...), tc.extra...)...)
			requireNoPatchStep(t, result)
			if result.Exit != 11 {
				t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
			}
		})
	}
}

// A manifest that uses a version a rule of the record removes is named, and no
// patch-step line is given. A manifest that does not use it gets the line.
func TestScanPatchStepVersionRemovedByTheRecord(t *testing.T) {
	t.Parallel()
	att := patchAttestation(crdLineRuleID)
	k := newAttestedCRD(t, &att, crdLineRule)
	result := crdScan(t, k, []string{kafkaV1beta2Doc}, patchArgs...)
	requireNeverCovered(t, result)
	requireNoPatchStep(t, result)
	if result.Exit != 11 || !hasComponentGap(result.Report, "strimzi", scanreport.ReasonLineNotAttested, "strimzi 0.51 no longer serves kafka.strimzi.io/v1beta2/Kafka, which your manifests use") {
		t.Fatalf("exit %d gaps %+v", result.Exit, result.Report.Gaps)
	}
	result = crdScan(t, k, []string{kafkaV1Doc}, patchArgs...)
	if len(patchSteps(result.Report)) != 1 || result.Exit != 11 {
		t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
	}
	// A listed rule whose removed versions cannot be read refuses the line.
	k.crdKnowledge.rules[0].SetMembers = nil
	requireNoPatchStep(t, crdScan(t, k, []string{kafkaV1Doc}, patchArgs...))
}

// storeKnowledge is knowledge read from a store with the given state.
type storeKnowledge struct {
	Knowledge
	info StoreInfo
}

func (k storeKnowledge) Store() *StoreInfo { return &k.info }

// scanStore is crdScan of a store: it takes no --now, the store's time stands.
func scanStore(t *testing.T, knowledge storeKnowledge) Result {
	t.Helper()
	knowledge.info.EvaluatedAt = parseNow(t)
	_, paths := files(t, map[string]string{"kafka.yaml": kafkaV1Doc})
	return mustScan(t, knowledge, append(append([]string{}, paths...), patchArgs...)...)
}

// A rule this build cannot read may overlap the pair, so no line is given.
func TestScanPatchStepRefusedWithUnreadRules(t *testing.T) {
	t.Parallel()
	att := patchAttestation()
	for name, info := range map[string]StoreInfo{
		"deferred rules":    {Deferred: map[string]int{"strimzi": 1}},
		"unreadable target": {Unreadable: map[string]bool{"strimzi": true}},
	} {
		t.Run(name, func(t *testing.T) {
			result := scanStore(t, storeKnowledge{newAttestedCRD(t, &att), info})
			requireNoPatchStep(t, result)
			if result.Exit != 11 {
				t.Fatalf("exit %d", result.Exit)
			}
		})
	}
	// The same store with nothing missing gives the line.
	result := scanStore(t, storeKnowledge{Knowledge: newAttestedCRD(t, &att)})
	if len(patchSteps(result.Report)) != 1 {
		t.Fatalf("gaps %v", gapReasons(result.Report))
	}
}
