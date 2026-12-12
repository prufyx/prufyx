// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"encoding/json"
	"errors"
	"testing"
)

// A list that mixes a window rule with any other rule has no schema: it fails
// closed instead of answering with the window schema (a window document holds
// window rules and nothing else).
func TestRulesSchemaForMixedWindowPackFailsClosed(t *testing.T) {
	window, err := json.Marshal(kSpec{}.build())
	if err != nil {
		t.Fatal(err)
	}
	other := json.RawMessage(`{"operator":"require_component_version"}`)
	notAnObject := json.RawMessage(`[1]`)

	if schema, err := RulesSchemaFor([]json.RawMessage{window}); err != nil || schema != RulesSchemaKubernetesWindow {
		t.Fatalf("window rules alone: %q %v", schema, err)
	}
	if schema, err := RulesSchemaFor([]json.RawMessage{window, window}); err != nil || schema != RulesSchemaKubernetesWindow {
		t.Fatalf("two window rules: %q %v", schema, err)
	}
	for name, rules := range map[string][]json.RawMessage{
		"window then other":     {window, other},
		"other then window":     {other, window},
		"window among others":   {other, window, other},
		"window and non-object": {window, notAnObject},
	} {
		schema, err := RulesSchemaFor(rules)
		if err == nil || schema != "" || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want a refusal and no schema, got %q %v", name, schema, err)
		}
	}
	// Unchanged for a list without a window rule.
	if schema, err := RulesSchemaFor([]json.RawMessage{other}); err != nil || schema == RulesSchemaKubernetesWindow {
		t.Fatalf("a plain rule must not get the window schema: %q %v", schema, err)
	}
	// ParseRuleSet refuses the mixed document too (the two checks agree).
	mixed := kDocRaw(t, RulesSchemaKubernetesWindow, nil, []map[string]any{kSpec{}.build(), {"id": "zz-other", "operator": "require_component_version"}})
	if _, err := ParseRuleSet(mixed, EmptyRegistry()); err == nil {
		t.Fatal("a mixed window document must not parse")
	}
}
