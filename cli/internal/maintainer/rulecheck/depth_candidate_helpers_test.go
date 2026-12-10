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

// depthEntries reads one contributed candidate file.
func depthEntries(t *testing.T, file string) ([]byte, []Entry) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "contrib", "rules", file))
	if err != nil {
		t.Fatal(err)
	}
	var entries []Entry
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	return raw, entries
}

func depthEntry(t *testing.T, file, ruleID string) Entry {
	t.Helper()
	_, entries := depthEntries(t, file)
	for _, e := range entries {
		var body struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(e.Rule, &body); err != nil {
			t.Fatal(err)
		}
		if body.ID == ruleID {
			return e
		}
	}
	t.Fatalf("rule %s not in %s", ruleID, file)
	return Entry{}
}

// depthComponent is one component of a declared bundle side.
type depthComponent struct {
	purl, version, facts string
}

func depthSide(components ...depthComponent) string {
	var parts []string
	for _, c := range components {
		parts = append(parts, `{"component":"`+c.purl+`","version":"`+c.version+`","facts":[`+c.facts+`]}`)
	}
	return `{"components":[` + strings.Join(parts, ",") + `]}`
}

// depthFacts joins fact objects in the ascending id order the input parser requires.
func depthFacts(parts ...string) string {
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func depthBool(id string, value bool) string {
	if value {
		return `{"id":"` + id + `","state":"declared","boolValue":true}`
	}
	return `{"id":"` + id + `","state":"declared","boolValue":false}`
}

// depthEngine compiles one contributed rule exactly as the engine would load a
// published rule and evaluates one declared bundle pair against it.
func depthEngine(t *testing.T, entry Entry, current, proposed string) constraintengine.Claim {
	t.Helper()
	var definitions []constraintengine.FactDefinition
	for _, fact := range entry.RequiredFacts {
		definitions = append(definitions, constraintengine.FactDefinition{ID: fact.ID, Component: fact.Component, Type: constraintengine.FactBool})
	}
	registry, err := constraintengine.NewRegistry(definitions)
	if err != nil {
		t.Fatal(err)
	}
	rules := []json.RawMessage{entry.Rule}
	schema, err := constraintengine.RulesSchemaFor(rules)
	if err != nil {
		t.Fatal(err)
	}
	document, _ := json.Marshal(map[string]any{
		"schema": schema, "revision": "1", "policyId": "community-local",
		"policyDigest": digestOf([]byte("depth candidate test policy")), "rules": rules,
	})
	ruleSet, err := constraintengine.ParseRuleSet(document, registry)
	if err != nil {
		t.Fatal(err)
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

// depthValidates runs the candidate validator over a whole file.
func depthValidates(t *testing.T, file string) {
	t.Helper()
	raw, _ := depthEntries(t, file)
	result, err := Validate(raw, Options{})
	if err != nil || !result.Valid {
		t.Fatalf("err=%v findings=%+v", err, result.Findings)
	}
}

// depthPinned fails when the rule text lacks any pinned revision or carries a
// safety claim.
func depthPinned(t *testing.T, entry Entry, revisions ...string) {
	t.Helper()
	text := string(entry.Rule)
	for _, want := range revisions {
		if !strings.Contains(text, want) {
			t.Fatalf("missing pinned revision %s", want)
		}
	}
	if strings.Contains(strings.ToLower(text+entry.Description), "safe") {
		t.Fatal("wording must not claim safety")
	}
	if strings.Contains(text, "derivedAt") || strings.Contains(text, "\"basis\"") {
		t.Fatal("a contribution candidate must carry no derivation or basis")
	}
}
