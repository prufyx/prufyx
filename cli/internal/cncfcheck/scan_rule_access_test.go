// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"testing"
)

// scanRuleAccessRaw is the part of a raw rule the accessors expose, decoded
// on its own here so the test never reads it through NewScanRule.
type scanRuleAccessRaw struct {
	Operator   string `json:"operator"`
	Dependency *struct {
		Side       string `json:"side"`
		Component  string `json:"component"`
		Comparison string `json:"comparison"`
		Version    string `json:"version"`
	} `json:"dependency"`
}

// TestScanRuleAccessorsMatchEmbeddedPack: for every entry of the embedded
// pack NewScanRule exposes the operator the raw rule names, and a bound
// exactly when the raw rule holds a dependency, with its four members. The
// pack is read through the package loader, so the test holds in a plain
// build and in a synthetic-knowledge build alike.
func TestScanRuleAccessorsMatchEmbeddedPack(t *testing.T) {
	t.Parallel()
	b, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if len(b.pack.Entries) == 0 {
		t.Fatal("the pack holds no rule")
	}
	withDependency, withoutDependency := 0, 0
	for _, entry := range b.pack.Entries {
		var raw scanRuleAccessRaw
		if err := json.Unmarshal(entry.Rule, &raw); err != nil {
			t.Fatalf("%s: raw rule: %v", entry.Project, err)
		}
		rule, err := NewScanRule(entry.Project, entry.Description, entry.Rule)
		if err != nil {
			t.Fatalf("%s %q: %v", entry.Project, raw.Operator, err)
		}
		if rule.Operator() != raw.Operator {
			t.Fatalf("%s: Operator %q, raw operator %q", entry.Project, rule.Operator(), raw.Operator)
		}
		got, ok := rule.DependencyBound()
		if raw.Dependency == nil {
			withoutDependency++
			if ok {
				t.Fatalf("%s %q: a rule without a dependency reports %+v", entry.Project, raw.Operator, got)
			}
			continue
		}
		withDependency++
		want := RuleDependency{Side: raw.Dependency.Side, Component: raw.Dependency.Component, Comparison: raw.Dependency.Comparison, Version: raw.Dependency.Version}
		if !ok || got != want {
			t.Fatalf("%s %q: DependencyBound %+v %v, want %+v true", entry.Project, raw.Operator, got, ok, want)
		}
	}
	if withDependency == 0 || withoutDependency == 0 {
		t.Fatalf("rules with a dependency %d, without %d: the pack no longer exercises both", withDependency, withoutDependency)
	}
}

// TestScanRuleAccessors: the zero ScanRule, and one rule of each operator
// kind the accessors tell apart. The bound is exposed for a
// require_component_version rule that holds one and for nothing else; a
// rule that holds no dependency reports none, since the accessors add
// nothing to the admitted rule.
func TestScanRuleAccessors(t *testing.T) {
	t.Parallel()
	var zero ScanRule
	if zero.Operator() != "" {
		t.Fatalf("zero Operator %q", zero.Operator())
	}
	if bound, ok := zero.DependencyBound(); ok || bound != (RuleDependency{}) {
		t.Fatalf("zero DependencyBound %+v %v", bound, ok)
	}
	const subject = `"subject":{"component":"pkg:github/kubernetes/kubernetes","from":"1.25.0","to":"1.26.0"}`
	const wideSubject = `"subject":{"component":"pkg:github/kubernetes/kubernetes","from":"1.33.0","to":"1.37.0"}`
	const dependency = `"dependency":{"side":"proposed","component":"pkg:generic/ruby","comparison":"gte","version":"3.2.0"},`
	none := RuleDependency{}
	wantBound := RuleDependency{Side: "proposed", Component: "pkg:generic/ruby", Comparison: "gte", Version: "3.2.0"}
	cases := []struct {
		name     string
		raw      string
		operator string
		bound    RuleDependency
		hasBound bool
	}{
		{"version requirement", `{"id":"kubernetes.a","operator":"require_component_version",` + subject + `,` + dependency + `"evidence":{},"nextAction":"x"}`, "require_component_version", wantBound, true},
		{"version requirement without a dependency", `{"id":"kubernetes.b","operator":"require_component_version",` + subject + `,"evidence":{},"nextAction":"x"}`, "require_component_version", none, false},
		{"intermediate requirement", `{"id":"kubernetes.c","operator":"require_intermediate_version",` + wideSubject + `,"intermediate":"1.34.0","evidence":{},"nextAction":"x"}`, "require_intermediate_version", none, false},
		{"forbidden target", `{"id":"kubernetes.d","operator":"forbid_target_version",` + subject + `,"evidence":{},"nextAction":"x"}`, "forbid_target_version", none, false},
		{"forbidden target holding a dependency member", `{"id":"kubernetes.e","operator":"forbid_target_version",` + subject + `,` + dependency + `"evidence":{},"nextAction":"x"}`, "forbid_target_version", none, false},
		{"fact-reading rule", `{"id":"kubernetes.f","operator":"forbid_predicate_value",` + subject + `,"condition":{"side":"proposed","component":"pkg:github/kubernetes/kubernetes","factId":"component.kubernetes.hpa_v2beta2_removed_gvk_present","boolValue":true},"evidence":{"basis":"lead"},"nextAction":"x"}`, "forbid_predicate_value", none, false},
		{"one-way notice", `{"id":"kubernetes.g","operator":"notice_one_way",` + subject + `,"evidence":{},"nextAction":"x"}`, "notice_one_way", none, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule, err := NewScanRule("kubernetes", "d", []byte(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			if rule.Operator() != tc.operator {
				t.Fatalf("Operator %q, want %q", rule.Operator(), tc.operator)
			}
			bound, ok := rule.DependencyBound()
			if ok != tc.hasBound || bound != tc.bound {
				t.Fatalf("DependencyBound %+v %v, want %+v %v", bound, ok, tc.bound, tc.hasBound)
			}
			// The bound is a copy: changing it leaves the rule as it was.
			bound.Side, bound.Component, bound.Comparison, bound.Version = "changed", "changed", "changed", "changed"
			if again, ok := rule.DependencyBound(); ok != tc.hasBound || again != tc.bound {
				t.Fatalf("DependencyBound after a change to the first copy %+v %v, want %+v %v", again, ok, tc.bound, tc.hasBound)
			}
		})
	}
}
