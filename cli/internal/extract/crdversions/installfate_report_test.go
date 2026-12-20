// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

func compiledReport(t *testing.T, entry extract.Entry, input []byte, now time.Time) constraintengine.Report {
	t.Helper()
	registry, err := constraintengine.NewCompiledRegistry(cncfcheck.CompiledFactDefinitions())
	must(t, err)
	ruleRaw, err := json.Marshal(entry.Rule)
	must(t, err)
	schema, err := constraintengine.RulesSchemaFor([]json.RawMessage{ruleRaw})
	must(t, err)
	doc, err := json.Marshal(map[string]any{
		"schema": schema, "revision": "install-fate", "policyId": "install-fate",
		"policyDigest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		"rules":        []json.RawMessage{ruleRaw},
	})
	must(t, err)
	rules, err := constraintengine.ParseRuleSet(doc, registry)
	must(t, err)
	in, err := constraintengine.ParseInput(input, registry)
	must(t, err)
	report, err := constraintengine.Evaluate(in, rules, now)
	must(t, err)
	return report
}

// What a reader of the result sees for the removed-definition rules: the
// claim lists the declared fate fact as a required fact, the report carries
// the omission that the input is declared and not observed, the declared
// value is covered by the input digest (another value, another digest), and
// the same input replays to the same report. The declared value itself is
// printed beside the claim by the report of the check command
// (`declaredFacts` in cli/internal/cncfcheck, declared_facts_test.go there).
func TestRemovedDefinitionReportDisclosure(t *testing.T) {
	out := installFateOut(t, "openyurt")
	tg := target(t, "openyurt")
	byToken := map[string]fateEntry{}
	for _, r := range fateRules(t, out) {
		byToken[r.Rule.AppliesWhen[0].EnumValue] = r
	}
	if len(byToken) != 2 {
		t.Fatalf("%d rules", len(byToken))
	}
	now := derivedAt.Add(24 * time.Hour)
	member := []string{"apps.openyurt.io/v1alpha1/YurtAppOverrider"}
	blockedIn := fateInputDoc(tg, "1.6.0", "1.7.0", fateInput{"blocked", "deleted", "complete", member})
	unknownIn := fateInputDoc(tg, "1.6.0", "1.7.0", fateInput{"unknown", "", "complete", nil})
	reports := map[string]constraintengine.Report{}
	for name, tc := range map[string]struct {
		token string
		input []byte
		want  string
	}{
		"blocked": {"deleted", blockedIn, "BLOCKED"},
		"unknown": {"deleted", unknownIn, "UNKNOWN"},
	} {
		rep := compiledReport(t, byToken[tc.token].Entry, tc.input, now)
		reports[name] = rep
		if len(rep.Claims) != 1 || rep.Claims[0].Status != tc.want {
			t.Fatalf("%s: %+v", name, rep.Claims)
		}
		if !slices.Contains(rep.Omissions, "OPERATOR_DECLARED_INPUT_NOT_LIVE_OBSERVATION") {
			t.Fatalf("%s: omissions %v", name, rep.Omissions)
		}
		var facts []string
		for _, f := range rep.Claims[0].RequiredFacts {
			facts = append(facts, f.FactID)
		}
		if !slices.Contains(facts, fateFactID(tg.FactProject)) || !slices.Contains(facts, tg.FactID()) {
			t.Fatalf("%s: required facts %v", name, facts)
		}
		// Replay: the same input and time give the same report bytes.
		a, err := json.Marshal(rep)
		must(t, err)
		b, err := json.Marshal(compiledReport(t, byToken[tc.token].Entry, tc.input, now))
		must(t, err)
		if !bytes.Equal(a, b) {
			t.Fatalf("%s: replay differs", name)
		}
	}
	// The declared value is part of what the digest binds.
	other := compiledReport(t, byToken["kept"].Entry, fateInputDoc(tg, "1.6.0", "1.7.0", fateInput{"kept", "kept", "complete", member}), now)
	if other.InputDigest == reports["blocked"].InputDigest {
		t.Fatal("the input digest does not bind the declared fate")
	}
}

// Both texts of a rule's description say what a pass leaves out: the notChecked
// sentence and the crds/ phrase, and that the fate fact is declared and not
// checked.
func TestRemovedDefinitionDescriptionStatesWhatIsNotChecked(t *testing.T) {
	out := installFateOut(t, "openyurt")
	rules := fateRules(t, out)
	if len(rules) != 2 {
		t.Fatalf("%d rules", len(rules))
	}
	for _, r := range rules {
		d := r.Entry.Description
		for _, want := range []string{
			"Not checked: objects that exist only in the cluster and are not in the declared apply set",
			"new definition versions that a chart upgrade does not apply from a crds/ directory",
			"The fate fact is declared by you and not checked.",
		} {
			if !strings.Contains(d, want) {
				t.Fatalf("rule %s lacks %q: %q", r.Rule.ID, want, d)
			}
		}
	}
}
