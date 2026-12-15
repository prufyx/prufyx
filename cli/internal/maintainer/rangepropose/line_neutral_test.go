// SPDX-License-Identifier: AGPL-3.0-only

package rangepropose

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
)

var (
	ownKey    = FactKey{testComponent, testFact}
	modeFact  = FactKey{testComponent, "component.demo.mode"}
	otherFact = FactKey{testComponent, "component.demo.other"}
	setFact   = FactKey{testComponent, "component.demo.set"}
)

func neutral(keys ...FactKey) map[FactKey]bool {
	m := map[FactKey]bool{}
	for _, k := range keys {
		m[k] = true
	}
	return m
}

func cond(side string, k FactKey) map[string]any {
	return map[string]any{"side": side, "component": k.Component, "factId": k.FactID, "boolValue": true}
}

// setRule is a forbid_set_member rule: its own fact is the set fact.
func setRule(f *fixture, side string) map[string]any {
	r := rule("set-removed", "1.4.1", "1.5.0", f.both())
	delete(r, "condition")
	r["operator"] = "forbid_set_member"
	r["setCondition"] = map[string]any{"side": side, "component": testComponent, "factId": setFact.FactID, "members": []any{"a"}}
	return r
}

// A conditional rule is evaluated like an unconditional one only when every
// condition, and the rule's own fact, names a fact declared line-neutral. The
// declaration is an input; with none given nothing changes.
func TestLineNeutralConditions(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	for name, tc := range map[string]struct {
		when    []any
		neutral map[FactKey]bool
		relied  []FactKey // nil: the rule must stay in review
	}{
		"declared fact":                      {[]any{cond("proposed", modeFact)}, neutral(modeFact, ownKey), []FactKey{ownKey, modeFact}},
		"two declared facts":                 {[]any{cond("proposed", modeFact), cond("proposed", otherFact)}, neutral(modeFact, otherFact, ownKey), []FactKey{ownKey, modeFact, otherFact}},
		"the same fact twice":                {[]any{cond("proposed", modeFact), cond("proposed", modeFact)}, neutral(modeFact, ownKey), []FactKey{ownKey, modeFact}},
		"declared fact on the current side":  {[]any{cond("current", modeFact)}, neutral(modeFact, ownKey), []FactKey{ownKey, modeFact}},
		"no declaration":                     {[]any{cond("proposed", modeFact)}, nil, nil},
		"empty declaration":                  {[]any{cond("proposed", modeFact)}, map[FactKey]bool{}, nil},
		"undeclared fact":                    {[]any{cond("proposed", otherFact)}, neutral(modeFact, ownKey), nil},
		"declared first, undeclared second":  {[]any{cond("proposed", modeFact), cond("proposed", otherFact)}, neutral(modeFact, ownKey), nil},
		"undeclared first, declared second":  {[]any{cond("proposed", otherFact), cond("proposed", modeFact)}, neutral(modeFact, ownKey), nil},
		"same fact other component":          {[]any{cond("proposed", FactKey{"pkg:github/acme/other", modeFact.FactID})}, neutral(modeFact, ownKey), nil},
		"empty fact id":                      {[]any{cond("proposed", FactKey{testComponent, ""})}, neutral(FactKey{testComponent, ""}, ownKey), nil},
		"empty component":                    {[]any{cond("proposed", FactKey{"", modeFact.FactID})}, neutral(FactKey{"", modeFact.FactID}, ownKey), nil},
		"element without a fact":             {[]any{map[string]any{"side": "proposed"}}, neutral(modeFact, ownKey), nil},
		"null element":                       {[]any{nil}, neutral(modeFact, ownKey), nil},
		"declared but a false value":         {[]any{cond("proposed", modeFact)}, map[FactKey]bool{modeFact: false, ownKey: true}, nil},
		"own condition fact not declared":    {[]any{cond("proposed", modeFact)}, neutral(modeFact), nil},
		"own fact declared, element is not":  {[]any{cond("proposed", modeFact)}, neutral(ownKey), nil},
		"own fact declared false":            {[]any{cond("proposed", modeFact)}, map[FactKey]bool{modeFact: true, ownKey: false}, nil},
		"joined key shape does not collide":  {[]any{cond("proposed", modeFact)}, neutral(FactKey{"pkg:github/acme", "demo/" + modeFact.FactID}, ownKey), nil},
		"joined key shape, the other way":    {[]any{cond("proposed", FactKey{"pkg:github/acme", "demo/" + modeFact.FactID})}, neutral(modeFact, ownKey), nil},
		"declared fact, own fact of another": {[]any{cond("proposed", modeFact)}, neutral(modeFact, FactKey{"pkg:github/acme/other", testFact}), nil},
	} {
		t.Run(name, func(t *testing.T) {
			r := standardRule(f)
			r["appliesWhen"] = tc.when
			o := options(t, clone, r)
			o.LineNeutralFacts = tc.neutral
			rep := run(t, o)
			if tc.relied == nil {
				wantReview(t, rep, ReasonAppliesWhen)
				return
			}
			p := wantProposal(t, rep)
			if !slices.Contains(p.Flags, FlagConditionalLineNeutral) || !slices.Equal(p.LineNeutralRelied, tc.relied) {
				t.Fatalf("flags and facts relied on: %s", marshal(t, p))
			}
		})
	}
}

// Null is never an empty list of conditions, whatever the declaration holds.
// Any other non-array value is refused earlier still: the pack reader rejects
// the rule, so the run fails and nothing is proposed.
func TestLineNeutralNonArrayAppliesWhenStaysInReview(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	r := standardRule(f)
	r["appliesWhen"] = nil
	o := options(t, clone, r)
	o.LineNeutralFacts = neutral(modeFact, ownKey, otherFact)
	wantReview(t, run(t, o), ReasonAppliesWhen)
	for name, when := range map[string]any{
		"object": map[string]any{"component": testComponent}, "string": "x", "number": 5, "true": true,
	} {
		t.Run(name, func(t *testing.T) {
			r := standardRule(f)
			r["appliesWhen"] = when
			o := options(t, clone, r)
			o.LineNeutralFacts = neutral(modeFact, ownKey, otherFact)
			if rep, err := Run(context.Background(), o); err == nil {
				t.Fatalf("the run went on: %s", marshal(t, rep))
			}
		})
	}
}

// The rule's own fact and the set fact are checked like an applicability
// condition (the declaration may only be relied on when it covers every fact
// the verdict reads).
func TestLineNeutralChecksTheRulesOwnFact(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	when := []any{cond("proposed", modeFact)}
	t.Run("set fact declared", func(t *testing.T) {
		r := setRule(f, "proposed")
		r["appliesWhen"] = when
		o := options(t, clone, r)
		o.LineNeutralFacts = neutral(modeFact, setFact)
		p := wantProposal(t, run(t, o))
		if !slices.Equal(p.LineNeutralRelied, []FactKey{modeFact, setFact}) || !slices.Contains(p.Flags, FlagConditionalLineNeutral) {
			t.Fatalf("set rule: %s", marshal(t, p))
		}
	})
	t.Run("set fact not declared", func(t *testing.T) {
		r := setRule(f, "proposed")
		r["appliesWhen"] = when
		o := options(t, clone, r)
		o.LineNeutralFacts = neutral(modeFact)
		wantReview(t, run(t, o), ReasonAppliesWhen)
	})
	t.Run("set rule without a set condition", func(t *testing.T) {
		r := setRule(f, "proposed")
		delete(r, "setCondition")
		r["appliesWhen"] = when
		o := options(t, clone, r)
		o.LineNeutralFacts = neutral(modeFact, setFact, ownKey)
		wantReview(t, run(t, o), ReasonAppliesWhen)
	})
	t.Run("predicate rule without a condition", func(t *testing.T) {
		r := standardRule(f)
		delete(r, "condition")
		r["appliesWhen"] = when
		o := options(t, clone, r)
		o.LineNeutralFacts = neutral(modeFact, ownKey)
		wantReview(t, run(t, o), ReasonAppliesWhen)
	})
	t.Run("predicate fact not declared", func(t *testing.T) {
		r := standardRule(f)
		r["appliesWhen"] = when
		o := options(t, clone, r)
		o.LineNeutralFacts = neutral(modeFact, otherFact)
		wantReview(t, run(t, o), ReasonAppliesWhen)
	})
	t.Run("an unconditional rule relies on nothing", func(t *testing.T) {
		o := options(t, clone, standardRule(f))
		o.LineNeutralFacts = neutral(modeFact)
		p := wantProposal(t, run(t, o))
		if slices.Contains(p.Flags, FlagConditionalLineNeutral) || p.LineNeutralRelied != nil {
			t.Fatalf("unconditional proposal marked: %s", marshal(t, p))
		}
	})
}

// The jaeger shape: a conditional rule whose only counted source is on the to
// side.
func TestLineNeutralConditionalAndTargetOnly(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	when := []any{cond("proposed", modeFact), cond("proposed", otherFact)}
	t.Run("every fact declared", func(t *testing.T) {
		r := targetOnly(f)
		r["appliesWhen"] = when
		o := options(t, clone, r)
		o.LineNeutralFacts = neutral(modeFact, otherFact, ownKey)
		ts := wantTargetSeries(t, run(t, o))
		want := []string{"span-stable-only", "from-side-unverified", "target-series", FlagConditionalLineNeutral}
		if !slices.Equal(ts.Flags, want) || !slices.Equal(ts.LineNeutralRelied, []FactKey{ownKey, modeFact, otherFact}) {
			t.Fatalf("flags and facts relied on: %s", marshal(t, ts))
		}
		// Still list-only: the from bounds hold the basis the engine refuses.
		if !strings.Contains(marshal(t, ts.Candidate), `"basis":"REVIEWER_MUST_DECIDE"`) {
			t.Fatalf("candidate: %s", marshal(t, ts.Candidate))
		}
	})
	for name, declared := range map[string]map[FactKey]bool{
		"one fact undeclared":       neutral(modeFact, ownKey),
		"the other one undeclared":  neutral(otherFact, ownKey),
		"own fact undeclared":       neutral(modeFact, otherFact),
		"no declaration":            nil,
		"declared but a false flag": {modeFact: true, otherFact: false, ownKey: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := targetOnly(f)
			r["appliesWhen"] = when
			o := options(t, clone, r)
			o.LineNeutralFacts = declared
			v := wantReview(t, run(t, o), ReasonAppliesWhen)
			if len(v.Reasons) != 2 || v.Reasons[0].Code != ReasonAppliesWhen || v.Reasons[1].Code != ReasonTargetOnly {
				t.Fatalf("reasons: %s", marshal(t, v.Reasons))
			}
		})
	}
}

// A target-series candidate claims nothing about the from side by shape: a
// condition or applicability element on the current side keeps the rule in
// review.
func TestTargetSeriesNeedsOnlyProposedSideFacts(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	onlyTargetOnly := func(t *testing.T, r Report) {
		t.Helper()
		v := wantReview(t, r, ReasonTargetOnly)
		if len(v.Reasons) != 1 || v.Reasons[0].Code != ReasonTargetOnly {
			t.Fatalf("reasons: %s", marshal(t, v.Reasons))
		}
		if !strings.Contains(v.Reasons[0].Detail, "not shaped as a target-series rule") {
			t.Fatalf("the reason does not say why: %s", v.Reasons[0].Detail)
		}
	}
	t.Run("condition on the current side", func(t *testing.T) {
		r := targetOnly(f)
		r["condition"].(map[string]any)["side"] = "current"
		onlyTargetOnly(t, run(t, options(t, clone, r)))
	})
	t.Run("condition without a side", func(t *testing.T) {
		r := targetOnly(f)
		delete(r["condition"].(map[string]any), "side")
		onlyTargetOnly(t, run(t, options(t, clone, r)))
	})
	t.Run("condition missing", func(t *testing.T) {
		r := targetOnly(f)
		delete(r, "condition")
		onlyTargetOnly(t, run(t, options(t, clone, r)))
	})
	t.Run("set condition on the current side", func(t *testing.T) {
		r := setRule(f, "current")
		r["evidence"] = targetOnly(f)["evidence"]
		onlyTargetOnly(t, run(t, options(t, clone, r)))
	})
	t.Run("set condition on the proposed side is a candidate", func(t *testing.T) {
		r := setRule(f, "proposed")
		r["evidence"] = targetOnly(f)["evidence"]
		wantTargetSeries(t, run(t, options(t, clone, r)))
	})
	t.Run("applicability element on the current side, declared neutral", func(t *testing.T) {
		r := targetOnly(f)
		r["appliesWhen"] = []any{cond("current", modeFact)}
		o := options(t, clone, r)
		o.LineNeutralFacts = neutral(modeFact, ownKey)
		onlyTargetOnly(t, run(t, o))
	})
	t.Run("one applicability element on the current side among proposed ones", func(t *testing.T) {
		r := targetOnly(f)
		r["appliesWhen"] = []any{cond("proposed", modeFact), cond("current", otherFact)}
		o := options(t, clone, r)
		o.LineNeutralFacts = neutral(modeFact, otherFact, ownKey)
		onlyTargetOnly(t, run(t, o))
	})
	t.Run("applicability element without a side", func(t *testing.T) {
		r := targetOnly(f)
		r["appliesWhen"] = []any{map[string]any{"component": testComponent, "factId": modeFact.FactID, "boolValue": true}}
		o := options(t, clone, r)
		o.LineNeutralFacts = neutral(modeFact, ownKey)
		onlyTargetOnly(t, run(t, o))
	})
	// The side rule is for the target-series class only: an ordinary proposal
	// with sources on both sides is unchanged.
	t.Run("sources on both sides, condition on the current side", func(t *testing.T) {
		r := standardRule(f)
		r["condition"].(map[string]any)["side"] = "current"
		wantProposal(t, run(t, options(t, clone, r)))
	})
}

// The declaration is bound into the output.
func TestLineNeutralDigestIsBound(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	r := standardRule(f)
	r["appliesWhen"] = []any{cond("proposed", modeFact)}
	o := options(t, clone, r)
	digests := map[string]string{}
	for name, table := range map[string]map[FactKey]bool{
		"nil": nil, "empty": {}, "only false": {modeFact: false},
		"two": neutral(modeFact, ownKey), "two again": neutral(ownKey, modeFact), "three": neutral(modeFact, ownKey, otherFact),
		"joined shape a": neutral(FactKey{"pkg:github/acme", "demo/component.x"}),
		"joined shape b": neutral(FactKey{"pkg:github/acme/demo", "component.x"}),
		"false extra":    {modeFact: true, ownKey: true, otherFact: false},
	} {
		o.LineNeutralFacts = table
		digests[name] = run(t, o).Binding.LineNeutralDigest
	}
	for _, name := range []string{"nil", "empty", "only false"} {
		if digests[name] != "" {
			t.Errorf("%s: digest %q", name, digests[name])
		}
	}
	if !strings.HasPrefix(digests["two"], "sha256:") || len(digests["two"]) != len("sha256:")+64 {
		t.Fatalf("digest: %q", digests["two"])
	}
	if digests["two"] != digests["two again"] || digests["two"] != digests["false extra"] {
		t.Errorf("the digest depends on map order or on a false entry: %q %q %q", digests["two"], digests["two again"], digests["false extra"])
	}
	if digests["two"] == digests["three"] || digests["joined shape a"] == digests["joined shape b"] || digests["joined shape a"] == "" {
		t.Errorf("distinct declarations share a digest: %v", digests)
	}
	// A false entry declares nothing, so it is not part of the declaration.
	o.LineNeutralFacts = neutral(modeFact, ownKey, otherFact)
	three := run(t, o).Binding.LineNeutralDigest
	o.LineNeutralFacts = map[FactKey]bool{modeFact: true, ownKey: true, otherFact: true, setFact: false}
	if run(t, o).Binding.LineNeutralDigest != three {
		t.Error("a false entry changed the digest")
	}
}

// A run with an empty declaration is byte-identical to a run without one, and
// carries no trace of it.
func TestEmptyDeclarationLeavesTheOutputUnchanged(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	targetOnlyOther := targetOnly(f)
	targetOnlyOther["id"] = "target-only"
	targetOnlyOther["condition"].(map[string]any)["factId"] = "component.demo.target_only_fact"
	o := options(t, clone, standardRule(f), targetOnlyOther)
	var outputs []map[string][]byte
	for _, table := range []map[FactKey]bool{nil, {}, {modeFact: false}} {
		o.LineNeutralFacts = table
		rep := run(t, o)
		out, err := Files(rep)
		if err != nil {
			t.Fatal(err)
		}
		outputs = append(outputs, out)
		for name, b := range out {
			for _, trace := range []string{"lineNeutral", "conditional-line-neutral"} {
				if bytes.Contains(b, []byte(trace)) {
					t.Errorf("%s holds %q", name, trace)
				}
			}
		}
		if p := rep.Proposals; len(p) != 1 || len(rep.TargetSeries) != 1 ||
			!slices.Equal(p[0].Flags, []string{"span-stable-only", "adjacent-lines", "release-boundary-not-set"}) || p[0].LineNeutralRelied != nil ||
			!slices.Equal(rep.TargetSeries[0].Flags, []string{"span-stable-only", "from-side-unverified", "target-series"}) {
			t.Fatalf("report: %s", marshal(t, rep))
		}
	}
	for i := 1; i < len(outputs); i++ {
		for name := range outputs[0] {
			if !bytes.Equal(outputs[0][name], outputs[i][name]) {
				t.Errorf("%s differs between an absent and an empty declaration", name)
			}
		}
	}
	// A non-empty declaration that no rule relies on binds itself and flags no
	// proposal.
	o.LineNeutralFacts = neutral(modeFact)
	rep := run(t, o)
	if rep.Binding.LineNeutralDigest == "" || len(rep.Proposals) != 1 || slices.Contains(rep.Proposals[0].Flags, FlagConditionalLineNeutral) {
		t.Fatalf("report: %s", marshal(t, rep))
	}
	out, err := Files(rep)
	if err != nil || !bytes.Contains(out[ProposalsFile], []byte(`"lineNeutralDigest": "sha256:`)) || !bytes.Contains(out[ReviewFile], []byte(`"lineNeutralDigest": "sha256:`)) {
		t.Fatalf("outputs: %v\n%s", err, out[ProposalsFile])
	}
}

// The relied-on facts and the flag reach the written files.
func TestLineNeutralReliedFactsAreWritten(t *testing.T) {
	f := newFixture(t, standard())
	r := standardRule(f)
	r["appliesWhen"] = []any{cond("proposed", modeFact)}
	o := options(t, f.bare(), r)
	o.LineNeutralFacts = neutral(modeFact, ownKey)
	rep := run(t, o)
	out, err := Files(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"conditional-line-neutral"`, `"lineNeutralFactsRelied": [`, `"factId": "component.demo.mode"`} {
		if !bytes.Contains(out[ProposalsFile], []byte(want)) {
			t.Errorf("proposals file lacks %s:\n%s", want, out[ProposalsFile])
		}
	}
	if !strings.Contains(Summary(rep), FlagConditionalLineNeutral) {
		t.Errorf("summary: %s", Summary(rep))
	}
}
