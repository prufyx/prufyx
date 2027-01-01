// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract/crdbatchids"
)

// strimziDeclaredInput is a hand-written operator-declared input for Strimzi
// 0.51.0 -> 1.0.0: the four facts of the reviewed Kafka rule (Kafka v1beta2
// not used) and, when set is non-empty, a complete custom-resource version
// set holding only served versions.
func strimziDeclaredInput(set string) []byte {
	facts := `{"id":"component.strimzi.distribution","state":"declared","enumValue":"official_upstream"},` +
		`{"id":"component.strimzi.execution_surface","state":"declared","enumValue":"kafka_custom_resource"},` +
		`{"id":"component.strimzi.kafka_v1beta2_api_present","state":"declared","boolValue":false},` +
		`{"id":"component.strimzi.target_kafka_crd_admission_required","state":"declared","boolValue":true}`
	if set != "" {
		facts = `{"id":"` + crdStrimziFact + `","state":"declared","setValue":` + set + `},` + facts
	}
	return []byte(`{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED",` +
		`"current":{"components":[{"component":"` + crdStrimziComponent + `","version":"0.51.0","facts":[]}]},` +
		`"proposed":{"components":[{"component":"` + crdStrimziComponent + `","version":"1.0.0","facts":[` + facts + `]}]}}`)
}

const servedStrimziSet = `{"members":["kafka.strimzi.io/v1/Kafka","kafka.strimzi.io/v1/KafkaTopic"],"complete":true}`

// passingClaims fails unless every claim of the report passes, and returns
// how many of them read a custom-resource version set.
func passingClaims(t *testing.T, report Report, want int) int {
	t.Helper()
	if len(report.Check.Claims) != want {
		t.Fatalf("%d claims, want %d", len(report.Check.Claims), want)
	}
	reading := 0
	for _, claim := range report.Check.Claims {
		if claim.Status != "PASS" {
			t.Fatalf("claim %s %s %s", claim.RuleID, claim.Status, claim.ReasonCode)
		}
		if ReadsCustomResourceVersions(claim) {
			reading++
		}
	}
	return reading
}

// withheldClaims fails unless every claim of the report is a pass withheld for
// the open matter of the step into Strimzi 1.0.0 and the report does not exit
// 0. It returns how many of the claims read a custom-resource version set.
func withheldClaims(t *testing.T, report Report, want int) int {
	t.Helper()
	if len(report.Check.Claims) != want {
		t.Fatalf("%d claims, want %d", len(report.Check.Claims), want)
	}
	reading := 0
	for _, claim := range report.Check.Claims {
		if claim.Status != "UNKNOWN" || claim.ReasonCode != "RULE_TRANSITION_NOT_REVIEWED" || !constraintengine.PassLimitText(claim.NextAction) {
			t.Fatalf("claim %s %s %s %q", claim.RuleID, claim.Status, claim.ReasonCode, claim.NextAction)
		}
		if ReadsCustomResourceVersions(claim) {
			reading++
		}
	}
	if got := ClaimExit(report); got != 11 {
		t.Fatalf("withheld claims: exit %d, want 11", got)
	}
	return reading
}

// movedPair returns the pack with its Strimzi rules for 0.51.0 -> 1.0.0 moved
// to 1.0.0 -> 1.1.0, a step with no open matter, so that the exit rule over
// passing claims can still be stated.
func movedPair(t *testing.T, raw []byte) []byte {
	t.Helper()
	var pack rulePack
	if err := strictJSON(raw, &pack); err != nil {
		t.Fatal(err)
	}
	moved := 0
	for i := range pack.Entries {
		var rule map[string]any
		if err := json.Unmarshal(pack.Entries[i].Rule, &rule); err != nil {
			t.Fatal(err)
		}
		subject, _ := rule["subject"].(map[string]any)
		if subject["component"] != crdStrimziComponent || subject["from"] != "0.51.0" || subject["to"] != "1.0.0" {
			continue
		}
		subject["from"], subject["to"] = "1.0.0", "1.1.0"
		encoded, err := json.Marshal(rule)
		if err != nil {
			t.Fatal(err)
		}
		pack.Entries[i].Rule = encoded
		moved++
	}
	if moved == 0 {
		t.Fatal("no Strimzi rule to move")
	}
	out, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// movedInput is strimziDeclaredInput for the moved step.
func movedInput(set string) []byte {
	return []byte(strings.NewReplacer(`"version":"0.51.0"`, `"version":"1.0.0"`, `"version":"1.0.0"`, `"version":"1.1.0"`).Replace(string(strimziDeclaredInput(set))))
}

// The generic caller-input route evaluates every rule of the project. When
// one of them reads a custom-resource version set, passing every rule never
// exits 0, on embedded and on external knowledge alike: nothing yet shows
// that the published rules name every version the target release stops
// serving.
func TestClaimExitNeverPassesCustomResourceRules(t *testing.T) {
	t.Parallel()
	now := packClock(t)
	// On the step into 1.0.0 every one of these passes is withheld.
	real, err := syntheticBaseBundle(t).check("strimzi", "", strimziDeclaredInput(""), now)
	if err != nil {
		t.Fatal(err)
	}
	if reading := withheldClaims(t, real, 1); reading != 0 {
		t.Fatalf("Kafka rule alone: %d set claims", reading)
	}
	realPack := crdPack(t, compiledDefinitions(), crdKafkaEntry())
	realWithSet, err := assembleWith(realPack, compiledDefinitions())
	if err != nil {
		t.Fatal(err)
	}
	real, err = realWithSet.check("strimzi", "", strimziDeclaredInput(servedStrimziSet), now)
	if err != nil {
		t.Fatal(err)
	}
	if reading := withheldClaims(t, real, 2); reading != 1 {
		t.Fatalf("%d claims read the set", reading)
	}

	plain, err := assembleSynthetic(movedPair(t, syntheticBaseRaw(t)), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Baseline: the reviewed Kafka rule alone (syntheticBase holds no set
	// rule) passes and exits 0.
	report, err := plain.check("strimzi", "", movedInput(""), now)
	if err != nil {
		t.Fatal(err)
	}
	if reading := passingClaims(t, report, 1); reading != 0 || ClaimExit(report) != 0 {
		t.Fatalf("Kafka rule alone: %d set claims, exit %d", reading, ClaimExit(report))
	}

	pack := movedPair(t, realPack)
	withSet, err := assembleWith(pack, compiledDefinitions())
	if err != nil {
		t.Fatal(err)
	}
	report, err = withSet.check("strimzi", "", movedInput(servedStrimziSet), now)
	if err != nil {
		t.Fatal(err)
	}
	if reading := passingClaims(t, report, 2); reading != 1 {
		t.Fatalf("%d claims read the set", reading)
	}
	if got := ClaimExit(report); got != 11 {
		t.Fatalf("embedded: every claim passes and one reads the set: exit %d, want 11", got)
	}

	raw, err := ExportExternalBundleFromPack(pack, "9")
	if err != nil {
		t.Fatal(err)
	}
	external, err := ParseExternalBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	report, err = external.Evaluate("strimzi", movedInput(servedStrimziSet), now)
	if err != nil {
		t.Fatal(err)
	}
	if reading := passingClaims(t, report, 2); reading != 1 {
		t.Fatalf("external: %d claims read the set", reading)
	}
	if got := ClaimExit(report); got != 11 {
		t.Fatalf("external: exit %d, want 11", got)
	}

	// A removed version still blocks.
	const removed = `{"members":["kafka.strimzi.io/v1beta2/Kafka"],"complete":true}`
	for name, tc := range map[string]struct {
		bundle bundle
		input  []byte
	}{"moved step": {withSet, movedInput(removed)}, "step into 1.0.0": {realWithSet, strimziDeclaredInput(removed)}} {
		report, err = tc.bundle.check("strimzi", "", tc.input, now)
		if err != nil {
			t.Fatal(err)
		}
		if got := ClaimExit(report); got != 10 {
			t.Fatalf("%s, removed version: exit %d, want 10", name, got)
		}
	}

	// The shipped knowledge, at the clock of its custom-resource rules:
	// the reviewed Kafka rule and every published Strimzi set rule would
	// pass on a complete served set; each pass is withheld and the exit is
	// never 0.
	shipped, err := load()
	if err != nil {
		t.Fatal(err)
	}
	report, err = shipped.check("strimzi", "", strimziDeclaredInput(servedStrimziSet), packClock(t))
	if err != nil {
		t.Fatal(err)
	}
	sets := crdbatchids.Count("strimzi")
	if reading := withheldClaims(t, report, 1+sets); reading != sets {
		t.Fatalf("shipped: %d claims read the set, want %d", reading, sets)
	}
}

func TestReadsCustomResourceVersions(t *testing.T) {
	t.Parallel()
	claim := func(ids ...string) constraintengine.Claim {
		var c constraintengine.Claim
		for _, id := range ids {
			c.RequiredFacts = append(c.RequiredFacts, constraintengine.RequiredFact{Side: "proposed", Component: crdStrimziComponent, FactID: id})
		}
		return c
	}
	for id, want := range map[string]bool{
		crdStrimziFact: true,
		"component.argo_cd.custom_resource_versions_set":     true,
		"component.future.custom_resource_versions_set":      true,
		"component.strimzi.kafka_v1beta2_api_present":        false,
		"component.strimzi.custom_resource_versions_set_old": false,
		"component..custom_resource_versions_set":            false,
		"custom_resource_versions_set":                       false,
		"cluster.strimzi.custom_resource_versions_set":       false,
		// A rule over the spec fields a project's custom resources set passes
		// on the same kind of absence: it never exits 0 either.
		"component.strimzi.crd_fields_set":      true,
		"component.future.crd_fields_set":       true,
		"component.strimzi.crd_fields_set_old":  false,
		"component..crd_fields_set":             false,
		"crd_fields_set":                        false,
		"cluster.strimzi.crd_fields_set":        false,
		"component.strimzi.crd_enum_values_set": false,
	} {
		if got := ReadsCustomResourceVersions(claim("component.strimzi.distribution", id)); got != want {
			t.Fatalf("%s: %t, want %t", id, got, want)
		}
	}
	if ReadsCustomResourceVersions(claim()) {
		t.Fatal("a claim without facts reads no set")
	}
	// Every registered set is recognised.
	for _, d := range compiledDefinitions() {
		if d.Type == constraintengine.FactSet && strings.HasSuffix(d.ID, ".custom_resource_versions_set") && !ReadsCustomResourceVersions(claim(d.ID)) {
			t.Fatalf("%s not recognised", d.ID)
		}
	}
}
