// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

const kedaTemporalCandidate = "keda-temporal-rules-based-versioning-removal-2-20-0-to-2-21-0.json"

const (
	kedaTemporalPresent = "component.keda.temporal_trigger_present"
	kedaTemporalSetting = "component.keda.temporal_rules_based_versioning_setting_present"
)

func kedaTemporalRaw(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "contrib", "rules", kedaTemporalCandidate))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// kedaTemporalEngine compiles the contributed candidate exactly as the engine
// would load a published rule and evaluates one declared bundle against it.
func kedaTemporalEngine(t *testing.T, side, from, to string, facts string) constraintengine.Claim {
	t.Helper()
	var entries []Entry
	if err := json.Unmarshal(kedaTemporalRaw(t), &entries); err != nil || len(entries) != 1 {
		t.Fatalf("decode candidate: %v (%d entries)", err, len(entries))
	}
	var definitions []constraintengine.FactDefinition
	for _, fact := range entries[0].RequiredFacts {
		definitions = append(definitions, constraintengine.FactDefinition{ID: fact.ID, Component: fact.Component, Type: constraintengine.FactBool})
	}
	registry, err := constraintengine.NewRegistry(definitions)
	if err != nil {
		t.Fatal(err)
	}
	rules := []json.RawMessage{entries[0].Rule}
	schema, err := constraintengine.RulesSchemaFor(rules)
	if err != nil {
		t.Fatal(err)
	}
	document, _ := json.Marshal(map[string]any{
		"schema": schema, "revision": "1", "policyId": "community-local",
		"policyDigest": digestOf([]byte("keda temporal candidate test policy")), "rules": rules,
	})
	ruleSet, err := constraintengine.ParseRuleSet(document, registry)
	if err != nil {
		t.Fatal(err)
	}
	component := "pkg:github/kedacore/keda"
	proposed := `{"components":[{"component":"` + component + `","version":"` + to + `","facts":[` + facts + `]}]}`
	current := `{"components":[{"component":"` + component + `","version":"` + from + `","facts":[]}]}`
	if side == "current" {
		proposed, current = current, proposed
	}
	raw := `{"schema":"` + constraintengine.InputSchema + `","authority":"` + constraintengine.InputAuthority + `","current":` + current + `,"proposed":` + proposed + `}`
	input, err := constraintengine.ParseInput([]byte(raw), registry)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	report, err := constraintengine.Evaluate(input, ruleSet, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Claims) != 1 {
		t.Fatalf("claims = %d", len(report.Claims))
	}
	if report.Assessment == "SAFE" {
		t.Fatal("a rule report must never assess SAFE")
	}
	return report.Claims[0]
}

// kedaFacts joins fact objects in the ascending id order the input parser requires.
func kedaFacts(parts ...string) string {
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func kedaBool(id string, value bool) string {
	if value {
		return `{"id":"` + id + `","state":"declared","boolValue":true}`
	}
	return `{"id":"` + id + `","state":"declared","boolValue":false}`
}

func TestKEDATemporalCandidateValidates(t *testing.T) {
	result, err := Validate(kedaTemporalRaw(t), Options{})
	if err != nil || !result.Valid {
		t.Fatalf("err=%v findings=%+v", err, result.Findings)
	}
}

// Positive: a Temporal trigger carrying a removed setting blocks 2.20.0 -> 2.21.0.
func TestKEDATemporalPositiveBlocked(t *testing.T) {
	facts := kedaFacts(kedaBool(kedaTemporalPresent, true), kedaBool(kedaTemporalSetting, true))
	claim := kedaTemporalEngine(t, "proposed", "2.20.0", "2.21.0", facts)
	if claim.Status != "BLOCKED" || claim.ReasonCode != "REVIEWED_SOURCE_CONSTRAINT" {
		t.Fatalf("status=%s reason=%s", claim.Status, claim.ReasonCode)
	}
}

// Negative: a Temporal trigger without the removed settings passes this rule only.
func TestKEDATemporalNegativePass(t *testing.T) {
	facts := kedaFacts(kedaBool(kedaTemporalPresent, true), kedaBool(kedaTemporalSetting, false))
	claim := kedaTemporalEngine(t, "proposed", "2.20.0", "2.21.0", facts)
	if claim.Status != "PASS" {
		t.Fatalf("status=%s", claim.Status)
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestKEDATemporalNearMissesStayUnresolved(t *testing.T) {
	both := kedaFacts(kedaBool(kedaTemporalPresent, true), kedaBool(kedaTemporalSetting, true))
	for name, tc := range map[string]struct {
		side, from, to, facts string
	}{
		"no temporal trigger, setting declared anyway": {"proposed", "2.20.0", "2.21.0", kedaFacts(kedaBool(kedaTemporalPresent, false), kedaBool(kedaTemporalSetting, true))},
		"temporal guard missing":                       {"proposed", "2.20.0", "2.21.0", kedaBool(kedaTemporalSetting, true)},
		"setting fact missing":                         {"proposed", "2.20.0", "2.21.0", kedaBool(kedaTemporalPresent, true)},
		"setting fact unsupported":                     {"proposed", "2.20.0", "2.21.0", kedaFacts(kedaBool(kedaTemporalPresent, true), `{"id":"`+kedaTemporalSetting+`","state":"unsupported"}`)},
		"previous hop":                                 {"proposed", "2.19.0", "2.20.0", both},
		"patch of the target":                          {"proposed", "2.20.0", "2.21.1", both},
		"source patch":                                 {"proposed", "2.20.1", "2.21.0", both},
		"facts only on the current side":               {"current", "2.20.0", "2.21.0", both},
	} {
		claim := kedaTemporalEngine(t, tc.side, tc.from, tc.to, tc.facts)
		if claim.Status == "BLOCKED" || claim.Status == "PASS" {
			t.Fatalf("%s: status=%s", name, claim.Status)
		}
	}
}

// The evidence must carry the upstream line text pins for both releases and
// the shipped-claim wording must stay scoped.
func TestKEDATemporalCandidateEvidenceAndWording(t *testing.T) {
	var entries []Entry
	if err := json.Unmarshal(kedaTemporalRaw(t), &entries); err != nil {
		t.Fatal(err)
	}
	var body ruleBody
	if err := json.Unmarshal(entries[0].Rule, &body); err != nil {
		t.Fatal(err)
	}
	text := string(entries[0].Rule)
	for _, want := range []string{"5322ecb9c19fb37e59344afbb388471d40efc0d8", "626ded5d783108bedf647e20bbc83f8e458e02e4", "c4ddb41d59ef8c768ca707df52e06adac4c4a7ed"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing pinned revision %s", want)
		}
	}
	if strings.Contains(strings.ToLower(text+entries[0].Description), "safe") {
		t.Fatal("wording must not claim safety")
	}
}

// Pins the PASS semantics: guard true and the setting declared false is a
// PASS of this rule only, from declared facts, never a statement about the
// cluster.
func TestKEDATemporalGuardTrueSettingFalseIsPass(t *testing.T) {
	facts := kedaFacts(kedaBool(kedaTemporalPresent, true), kedaBool(kedaTemporalSetting, false))
	claim := kedaTemporalEngine(t, "proposed", "2.20.0", "2.21.0", facts)
	if claim.Status != "PASS" || claim.ReasonCode != "REVIEWED_SOURCE_CONSTRAINT" {
		t.Fatalf("status=%s reason=%s", claim.Status, claim.ReasonCode)
	}
}
