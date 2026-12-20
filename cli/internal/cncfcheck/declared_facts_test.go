// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// What a reader of the report of `check cncf` sees about a rule that reads a
// declared fact through its applicability: per claim, the state and the value
// the input declared for each such fact (`declaredFacts`), so the verdict can
// be read against what it rests on. The report of a rule that reads no fact
// through its applicability keeps its bytes. The synthetic rules are never
// published; the embedded pack stays untouched.

const (
	declaredComponent = "pkg:github/openyurtio/openyurt"
	declaredFateFact  = "component.openyurt.removed_definition_fate"
	declaredSetFact   = "component.openyurt.custom_resource_versions_set"
	declaredFlagFact  = "component.openyurt.synthetic_route_flag"
	declaredMember    = "apps.openyurt.io/v1alpha1/YurtAppOverrider"
)

var declaredFlag = constraintengine.FactDefinition{ID: declaredFlagFact, Component: declaredComponent, Type: constraintengine.FactBool}

// declaredEntry is a reviewed forbid_set_member rule of openyurt over the
// project's set fact, with the applicability given (none, or one fact).
func declaredEntry(id, applicability string) Entry {
	reviewedAt, validUntil := syntheticWindow()
	rule := `{"id":"` + id + `","operator":"forbid_set_member","subject":{"component":"` + declaredComponent + `","from":"1.6.0","to":"1.7.0"},` +
		`"setCondition":{"side":"proposed","component":"` + declaredComponent + `","factId":"` + declaredSetFact + `","members":["` + declaredMember + `"]},` +
		applicability +
		`"evidence":{"state":"active","reviewedAt":"` + reviewedAt + `","validUntil":"` + validUntil + `","sources":[{"id":"synthetic-source","url":"https://github.com/openyurtio/openyurt/blob/` + syntheticRevision + `/charts/yurt-manager/crds/yurtappoverriders.yaml","revision":"` + syntheticRevision + `","contentDigest":"sha256:` + strings.Repeat("0", 64) + `","startLine":1,"endLine":2}]},` +
		`"reasonCode":"CRD_VERSION_NOT_SERVED","nextAction":"remove the objects of the kind before the upgrade"}`
	facts := []Fact{{Side: "proposed", ID: declaredSetFact, Component: declaredComponent, Type: constraintengine.FactSet, Description: "Custom-resource versions of OpenYurt in the complete target apply set."}}
	switch {
	case strings.Contains(applicability, declaredFateFact):
		facts = append(facts, Fact{Side: "proposed", ID: declaredFateFact, Component: declaredComponent, Type: constraintengine.FactEnum, EnumTokens: []string{"deleted", "kept"}, Description: "Declared by you: what the upgrade route does with a removed definition."})
	case strings.Contains(applicability, declaredFlagFact):
		facts = append(facts, Fact{Side: "proposed", ID: declaredFlagFact, Component: declaredComponent, Type: constraintengine.FactBool, Description: "A synthetic flag of the test."})
	}
	return Entry{Project: "openyurt", Description: "Synthetic test-only removed-definition rule.", RequiredFacts: facts, Rule: json.RawMessage(rule)}
}

// declaredFactInput is a canonical input document of openyurt 1.6.0 -> 1.7.0
// whose proposed side declares the given facts, in ascending id order.
func declaredFactInput(t *testing.T, facts ...map[string]any) []byte {
	t.Helper()
	sort.Slice(facts, func(i, j int) bool { return facts[i]["id"].(string) < facts[j]["id"].(string) })
	raw, err := json.Marshal(map[string]any{
		"schema": constraintengine.InputSchema, "authority": constraintengine.InputAuthority,
		"current":  map[string]any{"components": []any{map[string]any{"component": declaredComponent, "version": "1.6.0", "facts": []any{}}}},
		"proposed": map[string]any{"components": []any{map[string]any{"component": declaredComponent, "version": "1.7.0", "facts": facts}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func declaredEnum(id, value string) map[string]any {
	return map[string]any{"id": id, "state": "declared", "enumValue": value}
}

func declaredBool(id string, value bool) map[string]any {
	return map[string]any{"id": id, "state": "declared", "boolValue": value}
}

func declaredSet(members ...string) map[string]any {
	return map[string]any{"id": declaredSetFact, "state": "declared", "setValue": map[string]any{"members": members, "complete": true}}
}

// selectedReport evaluates exactly the rule id of the synthetic bundle on
// input, the way `check cncf --rule` does, and returns the report and its
// bytes.
func selectedReport(t *testing.T, b bundle, ruleID string, input []byte) (Report, []byte) {
	t.Helper()
	parsed, err := constraintengine.ParseInput(input, b.registry)
	if err != nil {
		t.Fatalf("input refused: %v: %s", err, input)
	}
	selected, err := b.selectRule("openyurt", ruleID)
	if err != nil {
		t.Fatal(err)
	}
	report, err := b.reportSelection("openyurt", ruleID, false, parsed, selected, input, packClock(t))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalReport(report)
	if err != nil {
		t.Fatal(err)
	}
	return report, raw
}

func TestReportPrintsDeclaredFactsPerClaim(t *testing.T) {
	t.Parallel()
	const (
		fateID  = "openyurt.synthetic-removed-definition.1-6-0-to-1-7-0"
		plainID = "openyurt.synthetic-set-rule.1-6-0-to-1-7-0"
		flagID  = "openyurt.synthetic-flag-rule.1-6-0-to-1-7-0"
	)
	fate := declaredEntry(fateID, `"appliesWhen":[{"side":"proposed","component":"`+declaredComponent+`","factId":"`+declaredFateFact+`","enumValue":"deleted"}],`)
	plain := declaredEntry(plainID, "")
	flag := declaredEntry(flagID, `"appliesWhen":[{"side":"proposed","component":"`+declaredComponent+`","factId":"`+declaredFlagFact+`","boolValue":true}],`)
	extra := []constraintengine.FactDefinition{declaredFlag}
	b, err := assembleSynthetic(syntheticPack(t, packSchemaSet, extra, fate, plain, flag), extra)
	if err != nil {
		t.Fatal(err)
	}
	entry := func(ruleID, factID, tail string) string {
		return `"declaredFacts":[{"ruleId":"` + ruleID + `","side":"proposed","component":"` + declaredComponent + `","factId":"` + factID + `"` + tail + `}]`
	}
	for _, tc := range []struct {
		name   string
		rule   string
		status string
		want   string
		facts  []map[string]any
	}{
		{"blocked, the fate declared deleted", fateID, "BLOCKED", entry(fateID, declaredFateFact, `,"state":"declared","enumValue":"deleted"`), []map[string]any{declaredEnum(declaredFateFact, "deleted"), declaredSet(declaredMember)}},
		{"unknown, the fate not declared", fateID, "UNKNOWN", entry(fateID, declaredFateFact, `,"state":"absent"`), []map[string]any{declaredSet(declaredMember)}},
		{"unknown, the fate in the state missing", fateID, "UNKNOWN", entry(fateID, declaredFateFact, `,"state":"missing"`), []map[string]any{map[string]any{"id": declaredFateFact, "state": "missing"}, declaredSet(declaredMember)}},
		{"not matched, the other token", fateID, "UNKNOWN", entry(fateID, declaredFateFact, `,"state":"declared","enumValue":"kept"`), []map[string]any{declaredEnum(declaredFateFact, "kept"), declaredSet(declaredMember)}},
		{"not matched, a bool fact declared false", flagID, "UNKNOWN", entry(flagID, declaredFlagFact, `,"state":"declared","boolValue":false`), []map[string]any{declaredBool(declaredFlagFact, false), declaredSet(declaredMember)}},
		{"blocked, a bool fact declared true", flagID, "BLOCKED", entry(flagID, declaredFlagFact, `,"state":"declared","boolValue":true`), []map[string]any{declaredBool(declaredFlagFact, true), declaredSet(declaredMember)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, raw := selectedReport(t, b, tc.rule, declaredFactInput(t, tc.facts...))
			if len(report.Check.Claims) != 1 || report.Check.Claims[0].Status != tc.status {
				t.Fatalf("claims %+v, want one %s", report.Check.Claims, tc.status)
			}
			if !strings.Contains(string(raw), tc.want) {
				t.Fatalf("the report does not print the declared fact beside the claim:\n%s\nwant %s", raw, tc.want)
			}
			if !slices.Contains(report.Check.Omissions, "OPERATOR_DECLARED_INPUT_NOT_LIVE_OBSERVATION") {
				t.Fatalf("omissions %v", report.Check.Omissions)
			}
		})
	}
	// A rule that reads no fact through its applicability: nothing to print,
	// and the member is absent, so the report keeps its bytes.
	_, raw := selectedReport(t, b, plainID, declaredFactInput(t, declaredSet(declaredMember)))
	if strings.Contains(string(raw), `"declaredFacts"`) {
		t.Fatalf("a report without an applicability prints declared facts:\n%s", raw)
	}
}

// A rule with two applicabilities prints one declared fact per applicability,
// in the order the rule states them (the report member `declaredFacts`, per
// claim).
func TestReportPrintsOneDeclaredFactPerApplicabilityInRuleOrder(t *testing.T) {
	t.Parallel()
	const (
		fateFirstID = "openyurt.synthetic-fate-and-flag.1-6-0-to-1-7-0"
		flagFirstID = "openyurt.synthetic-flag-and-fate.1-6-0-to-1-7-0"
	)
	onFate := `{"side":"proposed","component":"` + declaredComponent + `","factId":"` + declaredFateFact + `","enumValue":"deleted"}`
	onFlag := `{"side":"proposed","component":"` + declaredComponent + `","factId":"` + declaredFlagFact + `","boolValue":true}`
	flagFact := Fact{Side: "proposed", ID: declaredFlagFact, Component: declaredComponent, Type: constraintengine.FactBool, Description: "A synthetic flag of the test."}
	fateFirst := declaredEntry(fateFirstID, `"appliesWhen":[`+onFate+`,`+onFlag+`],`)
	fateFirst.RequiredFacts = append(fateFirst.RequiredFacts, flagFact)
	flagFirst := declaredEntry(flagFirstID, `"appliesWhen":[`+onFlag+`,`+onFate+`],`)
	flagFirst.RequiredFacts = append(flagFirst.RequiredFacts, flagFact)
	extra := []constraintengine.FactDefinition{declaredFlag}
	b, err := assembleSynthetic(syntheticPack(t, packSchemaSet, extra, fateFirst, flagFirst), extra)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	onFateFact := DeclaredFact{Side: "proposed", Component: declaredComponent, FactID: declaredFateFact, State: "declared", EnumValue: "deleted"}
	onFlagFact := DeclaredFact{Side: "proposed", Component: declaredComponent, FactID: declaredFlagFact, State: "declared", BoolValue: &yes}
	for _, tc := range []struct {
		rule  string
		order []DeclaredFact
	}{
		{fateFirstID, []DeclaredFact{onFateFact, onFlagFact}},
		{flagFirstID, []DeclaredFact{onFlagFact, onFateFact}},
	} {
		report, raw := selectedReport(t, b, tc.rule, declaredFactInput(t, declaredEnum(declaredFateFact, "deleted"), declaredBool(declaredFlagFact, true), declaredSet(declaredMember)))
		var doc struct {
			DeclaredFacts []DeclaredFact `json:"declaredFacts"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		want := append([]DeclaredFact(nil), tc.order...)
		for i := range want {
			want[i].RuleID = tc.rule
		}
		if len(report.Check.Claims) != 1 || report.Check.Claims[0].Status != "BLOCKED" || !reflect.DeepEqual(doc.DeclaredFacts, want) {
			t.Fatalf("%s: claims %+v, declared facts %+v, want %+v", tc.rule, report.Check.Claims, doc.DeclaredFacts, want)
		}
	}
}
