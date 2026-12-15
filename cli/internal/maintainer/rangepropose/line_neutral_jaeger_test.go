// SPDX-License-Identifier: AGPL-3.0-only

package rangepropose

import (
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
)

const (
	jaegerComponent = "pkg:github/jaegertracing/jaeger"
	falcoComponent  = "pkg:github/falcosecurity/falco"
)

// reviewedTable is the declaration the maintainer command hands to the
// proposer: the reviewed table and nothing else.
func reviewedTable(t *testing.T) map[FactKey]bool {
	t.Helper()
	facts, err := cncfcheck.LineNeutralFacts()
	if err != nil {
		t.Fatal(err)
	}
	m := map[FactKey]bool{}
	for _, f := range facts {
		m[FactKey{Component: f.Key.Component, FactID: f.Key.FactID}] = true
	}
	return m
}

// withFact points the rule's condition and its applicability at the given facts.
func withFact(r map[string]any, cond, applies FactKey) map[string]any {
	r["condition"] = map[string]any{"side": "proposed", "component": cond.Component, "factId": cond.FactID, "boolValue": true}
	r["appliesWhen"] = []any{map[string]any{"side": "proposed", "component": applies.Component, "factId": applies.FactID, "boolValue": true}}
	return r
}

var (
	jaegerExplicit = FactKey{jaegerComponent, "component.jaeger.explicit_config_provided"}
	jaegerOfficial = FactKey{jaegerComponent, "component.jaeger.official_jaeger_distribution"}
	falcoRemoved   = FactKey{falcoComponent, "component.falco.removed_040_cli_flags_present"}
)

// A jaeger-shaped rule (condition on the declared explicit-config input,
// applicable to the official distribution) is a target-series candidate under
// the reviewed table.
func TestJaegerExplicitConfigRuleIsATargetSeriesCandidate(t *testing.T) {
	f := newFixture(t, standard())
	o := options(t, f.bare(), withFact(targetOnly(f), jaegerExplicit, jaegerOfficial))
	o.LineNeutralFacts = reviewedTable(t)
	ts := wantTargetSeries(t, run(t, o))
	want := []string{"span-stable-only", "from-side-unverified", "target-series", FlagConditionalLineNeutral}
	if !slices.Equal(ts.Flags, want) {
		t.Fatalf("flags: %v", ts.Flags)
	}
	if !slices.Equal(ts.LineNeutralRelied, []FactKey{jaegerExplicit, jaegerOfficial}) {
		t.Fatalf("facts relied on: %s", marshal(t, ts.LineNeutralRelied))
	}
}

// The falco fact that depends on the version stays in review, with the
// reviewed table as the declaration.
func TestFalcoVersionRelativeFactStaysInReview(t *testing.T) {
	f := newFixture(t, standard())
	o := options(t, f.bare(), withFact(targetOnly(f), falcoRemoved, jaegerOfficial))
	o.LineNeutralFacts = reviewedTable(t)
	wantReview(t, run(t, o), ReasonAppliesWhen)
}
