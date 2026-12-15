// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

const (
	falcoComponent  = "pkg:github/falcosecurity/falco"
	jaegerComponent = "pkg:github/jaegertracing/jaeger"
)

// The first entries are exactly the five reviewed ones. A fluentd entry is not
// among them: its meaning is not shown to hold on every tag of a line.
func TestLineNeutralFirstEntries(t *testing.T) {
	want := map[LineNeutralKey]LineNeutralClass{
		{falcoComponent, "component.falco.distribution"}:                   ClassDeclaredIdentity,
		{falcoComponent, "component.falco.execution_surface"}:              ClassDeclaredIdentity,
		{jaegerComponent, "component.jaeger.explicit_config_provided"}:     ClassDeclaredInputPresence,
		{jaegerComponent, "component.jaeger.non_memory_storage_required"}:  ClassDeclaredIntent,
		{jaegerComponent, "component.jaeger.official_jaeger_distribution"}: ClassDeclaredIdentity,
	}
	facts, err := LineNeutralFacts()
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(facts), len(want), facts)
	}
	for i, f := range facts {
		if want[f.Key] != f.Entry.Class || f.Entry.Reason == "" || strings.Contains(f.Entry.Reason, "\n") {
			t.Errorf("entry %+v", f)
		}
		if i > 0 && !lessKey(facts[i-1].Key, f.Key) {
			t.Errorf("entries not in key order at %d", i)
		}
	}
	for k := range lineNeutralTable {
		if strings.Contains(k.Component, "fluentd") {
			t.Errorf("fluentd is declared: %+v", k)
		}
	}
}

// Version-relative facts are not declared: their meaning is not shown to read
// the same on every tag of a line.
func TestLineNeutralTableLacksVersionRelativeFacts(t *testing.T) {
	for _, k := range []LineNeutralKey{
		{falcoComponent, "component.falco.removed_040_cli_flags_present"},
		{"pkg:github/fluent/fluentd", "component.fluentd.current_default_used"},
	} {
		if _, ok := lineNeutralTable[k]; ok {
			t.Errorf("declared: %+v", k)
		}
	}
	for k := range lineNeutralTable {
		if k.FactID == "component.falco.removed_040_cli_flags_present" || k.FactID == "component.fluentd.current_default_used" {
			t.Errorf("declared under another component: %+v", k)
		}
	}
}

// Every entry names a fact the compiled registry holds, with an equal
// component.
func TestLineNeutralTableMatchesCompiledRegistry(t *testing.T) {
	if err := ValidateLineNeutral(lineNeutralTable, compiledDefinitions()); err != nil {
		t.Fatal(err)
	}
	if len(lineNeutralTable) == 0 {
		t.Fatal("the table is empty")
	}
}

func TestLineNeutralValidationRefusesAStaleOrUnknownEntry(t *testing.T) {
	defs := []constraintengine.FactDefinition{
		{ID: "component.demo.mode", Component: "pkg:github/acme/demo", Type: constraintengine.FactBool},
		{ID: "component.demo.set", Component: "pkg:github/acme/demo", Type: constraintengine.FactSet},
	}
	good := LineNeutralEntry{Class: ClassDeclaredIntent, Reason: "operator states the intent"}
	key := LineNeutralKey{"pkg:github/acme/demo", "component.demo.mode"}
	if err := ValidateLineNeutral(map[LineNeutralKey]LineNeutralEntry{key: good}, defs); err != nil {
		t.Fatalf("a valid entry was refused: %v", err)
	}
	for name, table := range map[string]map[LineNeutralKey]LineNeutralEntry{
		"unknown fact id":       {{"pkg:github/acme/demo", "component.demo.gone"}: good},
		"other component":       {{"pkg:github/acme/other", "component.demo.mode"}: good},
		"component with suffix": {{"pkg:github/acme/demo/x", "component.demo.mode"}: good},
		"joined key shape":      {{"pkg:github/acme", "demo/component.demo.mode"}: good},
		"empty component":       {{"", "component.demo.mode"}: good},
		"empty fact id":         {{"pkg:github/acme/demo", ""}: good},
		"empty class":           {key: {Reason: "r"}},
		"unknown class":         {key: {Class: "line-neutral", Reason: "r"}},
		"empty reason":          {key: {Class: ClassDeclaredIntent}},
		"multi-line reason":     {key: {Class: ClassDeclaredIntent, Reason: "a\nb"}},
		"one stale among good":  {key: good, {"pkg:github/acme/demo", "component.demo.old"}: good},
		"set fact":              {{"pkg:github/acme/demo", "component.demo.set"}: good},
	} {
		if err := ValidateLineNeutral(table, defs); err == nil {
			t.Errorf("%s: the table was accepted", name)
		}
	}
}

// A struct key does not join: these two never collide.
func TestLineNeutralKeysDoNotCollide(t *testing.T) {
	a := LineNeutralKey{"pkg:github/acme", "demo/component.x"}
	b := LineNeutralKey{"pkg:github/acme/demo", "component.x"}
	if a == b {
		t.Fatal("keys are equal")
	}
	e := LineNeutralEntry{Class: ClassDeclaredIntent, Reason: "r"}
	if m := map[LineNeutralKey]LineNeutralEntry{a: e, b: e}; len(m) != 2 {
		t.Fatalf("collision: %d", len(m))
	}
}
