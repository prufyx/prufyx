package rangepropose

import "testing"

// A conditional rule is evaluated like an unconditional one only when every
// condition names a fact declared line-neutral. The declaration is an input;
// with none given nothing changes.
func TestLineNeutralConditions(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	cond := func(component, fact string) map[string]any {
		return map[string]any{"side": "current", "component": component, "factId": fact, "boolValue": true}
	}
	neutralKey := testComponent + "/component.demo.mode"
	for name, tc := range map[string]struct {
		when    []any
		neutral map[string]bool
		propose bool
	}{
		"declared fact":              {[]any{cond(testComponent, "component.demo.mode")}, map[string]bool{neutralKey: true}, true},
		"no declaration":             {[]any{cond(testComponent, "component.demo.mode")}, nil, false},
		"empty declaration":          {[]any{cond(testComponent, "component.demo.mode")}, map[string]bool{}, false},
		"undeclared fact":            {[]any{cond(testComponent, "component.demo.other")}, map[string]bool{neutralKey: true}, false},
		"one of two undeclared":      {[]any{cond(testComponent, "component.demo.mode"), cond(testComponent, "component.demo.other")}, map[string]bool{neutralKey: true}, false},
		"same fact other component":  {[]any{cond("pkg:github/acme/other", "component.demo.mode")}, map[string]bool{neutralKey: true}, false},
		"empty fact id":              {[]any{cond(testComponent, "")}, map[string]bool{"pkg:github/acme/demo/": true}, false},
		"element without a fact":     {[]any{map[string]any{"side": "current"}}, map[string]bool{neutralKey: true}, false},
		"null element":               {[]any{nil}, map[string]bool{neutralKey: true}, false},
		"declared but a false value": {[]any{cond(testComponent, "component.demo.mode")}, map[string]bool{neutralKey: false}, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := standardRule(f)
			r["appliesWhen"] = tc.when
			o := options(t, clone, r)
			o.LineNeutralFacts = tc.neutral
			rep := run(t, o)
			if tc.propose {
				p := wantProposal(t, rep)
				if len(p.Flags) == 0 {
					t.Fatalf("proposal without flags: %s", marshal(t, p))
				}
				return
			}
			wantReview(t, rep, ReasonAppliesWhen)
		})
	}
}
