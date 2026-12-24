// SPDX-License-Identifier: AGPL-3.0-only

package projectcheck

import (
	"encoding/json"
	"testing"
)

// loadEdited loads the shipped project pack after edit changed the evidence of
// every rule it returns true for.
func loadEdited(t *testing.T, edit func(rule, evidence map[string]any) bool) (bundle, int, error) {
	t.Helper()
	registry, err := packaged.ReadFile("data/projects.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := packaged.ReadFile("data/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var pack map[string]any
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatal(err)
	}
	edited := 0
	for _, entry := range pack["entries"].([]any) {
		rule := entry.(map[string]any)["rule"].(map[string]any)
		if edit(rule, rule["evidence"].(map[string]any)) {
			edited++
		}
	}
	changed, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadRaw(registry, changed, definitions())
	return b, edited, err
}

func TestProjectPackAsksTheEndTable(t *testing.T) {
	drop := func(operator string) func(rule, evidence map[string]any) bool {
		return func(rule, evidence map[string]any) bool {
			if rule["operator"] != operator || rule["range"] != nil || rule["severity"] != nil {
				return false
			}
			delete(evidence, "validUntil")
			return true
		}
	}
	b, edited, err := loadEdited(t, drop("forbid_predicate_value"))
	if err != nil || edited == 0 {
		t.Fatalf("exact pairs without an end: %d edited, %v", edited, err)
	}
	ends, err := ruleEnds(b.pack.Entries)
	if err != nil || len(ends) >= len(b.pack.Entries) {
		t.Fatalf("%d ends of %d rules, %v", len(ends), len(b.pack.Entries), err)
	}
	if got, err := knowledgeEntries(b.pack.Entries); err != nil || len(got) != len(ends) {
		t.Fatalf("%d entries, %d ends, %v", len(got), len(ends), err)
	}
	empty := func(_, evidence map[string]any) bool { evidence["validUntil"] = ""; return true }
	if _, _, err := loadEdited(t, empty); err == nil {
		t.Fatal("an empty end was accepted")
	}
}

// A rule that needs an end and lacks one is an error for the listings the
// --now guard and the release check read.
func TestProjectListingsFailOnAMissingEndThatIsNeeded(t *testing.T) {
	for name, rule := range map[string]string{
		"empty":   `{"id":"a","operator":"forbid_predicate_value","evidence":{"state":"active","validUntil":""}}`,
		"missing": `{"id":"a","operator":"forbid_target_version","evidence":{"state":"active"}}`,
	} {
		entries := []entry{{Rule: json.RawMessage(rule)}}
		if _, err := ruleEnds(entries); err == nil {
			t.Errorf("%s: ends accepted", name)
		}
		if _, err := knowledgeEntries(entries); err == nil {
			t.Errorf("%s: entries accepted", name)
		}
	}
}
