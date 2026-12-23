// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

const otherSynthGroup = "access.synth.example.io"

const alphaRuleID = "argo-cd.crd-definition-removal.alphas-synth-example-io.1-0-0-to-1-1-0"

func runDefinitions(t *testing.T, tg Target, ix customresources.Index, s synthRepo, set func(*Extractor)) *extract.Output {
	t.Helper()
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg).WithIndex(ix)
	x.removedDefinitions = true
	if set != nil {
		set(x)
	}
	out, err := extract.Run(context.Background(), x, ReleaseTags(x, s), s, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	return out
}

// tree is a release tree: the listed definitions by file name, and other
// files by path.
func tree(listed map[string]string, other map[string]string) map[string]string {
	out := map[string]string{}
	for name, body := range listed {
		out["deploy/crds/"+name] = body
	}
	for p, body := range other {
		out[p] = body
	}
	return out
}

func alphaBeta() map[string]string {
	return map[string]string{"a.yaml": crd("Alpha", "v1beta1", "v1"), "b.yaml": crd("Beta", "v1")}
}

func betaOnly() map[string]string { return map[string]string{"b.yaml": crd("Beta", "v1")} }

func definitionPair(from, to map[string]string) synthRepo {
	return newSynth(release{"v1.0.0", from}, release{"v1.1.0", to})
}

func synthIndex(tg Target) customresources.Index {
	return syntheticOwnership(tg, synthGroup, otherSynthGroup)
}

func definitionRuleIDs(out *extract.Output) []string {
	var ids []string
	for _, e := range out.Entries {
		if e.Rule.ReasonCode == definitionReasonCode {
			ids = append(ids, e.Rule.ID)
		}
	}
	return ids
}

func TestRemovedDefinitionSwitchIsOffByDefault(t *testing.T) {
	for _, tg := range Targets {
		if New(tg).removedDefinitions {
			t.Fatalf("%s turns the switch on", tg.Project)
		}
	}
	tg := synthTarget()
	s := definitionPair(tree(alphaBeta(), nil), tree(betaOnly(), nil))
	out := runDefinitions(t, tg, synthIndex(tg), s, func(x *Extractor) { x.removedDefinitions = false })
	if len(out.Entries) != 0 {
		t.Fatalf("entries %+v", out.Entries)
	}
	p, _ := pairOf(t, out, "1.0.0", "1.1.0")
	raw, err := json.Marshal(p.Proof)
	must(t, err)
	if bytes.Contains(raw, []byte("definitionRules")) {
		t.Fatalf("proof %s", raw)
	}
}

// The rule forbids every version any earlier-line release served, holds for
// both whole lines, says only what the trees show, and attests nothing.
func TestRemovedDefinitionRule(t *testing.T) {
	tg := synthTarget()
	tg.Attest = true
	s := newSynth(
		release{"v1.0.0", tree(alphaBeta(), nil)},
		release{"v1.0.1", tree(map[string]string{"a.yaml": crd("Alpha", "v1alpha1", "v1beta1", "v1"), "b.yaml": crd("Beta", "v1")}, nil)},
		release{"v1.1.0", tree(betaOnly(), nil)},
		release{"v1.1.1", tree(betaOnly(), map[string]string{
			// Test code and test trees do not ship: they name what they like.
			"pkg/register_test.go": "package pkg\n\nconst kind = \"Alpha\"\n",
			"test/fixture.go":      "package test\n\nconst plural = \"alphas\"\n",
			"pkg/other.go":         "package pkg\n\n// Alphabet and AlphaList are other words.\ntype AlphaList struct{}\n",
		})},
	)
	out := runDefinitions(t, tg, synthIndex(tg), s, nil)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || !slices.Equal(p.Rules, []string{alphaRuleID}) {
		t.Fatalf("pair %+v decisions %+v", p, proof.DefinitionRules)
	}
	e := ruleOf(t, out, alphaRuleID)
	want := []string{synthGroup + "/v1/Alpha", synthGroup + "/v1alpha1/Alpha", synthGroup + "/v1beta1/Alpha"}
	if !slices.Equal(e.Rule.SetCondition.Members, want) || e.Rule.Operator != "forbid_set_member" || e.Rule.Range == nil {
		t.Fatalf("rule %+v", e.Rule)
	}
	raw, err := json.Marshal(e)
	must(t, err)
	text := strings.ToLower(string(raw))
	for _, banned := range []string{"not_served", "not served", "no longer serve", "deleted", "renamed"} {
		if strings.Contains(text, banned) {
			t.Fatalf("%q in %s", banned, text)
		}
	}
	for _, needed := range []string{"another repository or chart", "by code"} {
		if !strings.Contains(e.Rule.NextAction, needed) {
			t.Fatalf("next action %q", e.Rule.NextAction)
		}
	}
	if proof.Completeness.Attestable || p.Attestation == nil || p.Attestation.Status != extract.PairNotAttested {
		t.Fatalf("attestation %+v completeness %+v", p.Attestation, proof.Completeness)
	}
	for _, a := range out.Attestations {
		if a.Line == "1.1" {
			t.Fatalf("line attested %+v", a)
		}
	}
	again := runDefinitions(t, tg, synthIndex(tg), s, nil)
	one, err := out.Files()
	must(t, err)
	two, err := again.Files()
	must(t, err)
	for name := range one {
		if !bytes.Equal(one[name], two[name]) {
			t.Fatalf("%s differs between runs", name)
		}
	}
}

func gzipGo(text string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(text))
	_ = w.Close()
	var lit strings.Builder
	for _, c := range b.Bytes() {
		fmt.Fprintf(&lit, "\\x%02x", c)
	}
	return "package assets\n\nvar data = []byte(\"" + lit.String() + "\")\n"
}

// Every case is a shape in which the rule could block objects that stay
// valid, or cannot be stated: no rule.
func TestRemovedDefinitionWithheld(t *testing.T) {
	chart := "apiVersion: v2\nname: c\nversion: 1.0.0\ndependencies:\n- name: dep\n  version: 1.0.0\n  repository: https://charts.example.org\n"
	code := func(path, body string) synthRepo {
		return definitionPair(tree(alphaBeta(), nil), tree(betaOnly(), map[string]string{path: body}))
	}
	from := func() release { return release{"v1.0.0", tree(alphaBeta(), nil)} }
	sole := map[string]string{"a.yaml": crdIn(otherSynthGroup, "Alpha", "v1"), "b.yaml": crd("Beta", "v1")}
	cases := []struct {
		name string
		repo synthRepo
		why  string // in the recorded decision; "" when no decision is made
	}{
		{"sole kind of its listed group", definitionPair(tree(sole, nil), tree(betaOnly(), nil)), "no other definition of group"},
		{"sibling is new in the later line", definitionPair(
			tree(map[string]string{"a.yaml": crd("Alpha", "v1"), "c.yaml": crdIn(otherSynthGroup, "Gamma", "v1")}, nil),
			tree(map[string]string{"b.yaml": crd("Beta", "v1"), "c.yaml": crdIn(otherSynthGroup, "Gamma", "v1")}, nil)), "no other definition of group"},
		{"sibling gone at a later patch", newSynth(from(), release{"v1.1.0", tree(betaOnly(), nil)},
			release{"v1.1.1", tree(map[string]string{"c.yaml": crdIn(otherSynthGroup, "Gamma", "v1")}, nil)}), "no other definition of group"},
		{"back at a later patch", newSynth(from(), release{"v1.1.0", tree(betaOnly(), nil)}, release{"v1.1.1", tree(alphaBeta(), nil)}), ""},
		{"gone only from a later patch", newSynth(from(), release{"v1.1.0", tree(alphaBeta(), nil)}, release{"v1.1.1", tree(betaOnly(), nil)}), ""},
		{"same kind under another name", definitionPair(tree(alphaBeta(), nil),
			tree(map[string]string{"a.yaml": strings.ReplaceAll(crd("Alpha", "v1"), "alphas", "alphae"), "b.yaml": crd("Beta", "v1")}, nil)), "still ships kind"},
		{"Go code names the kind", code("pkg/register.go", "package pkg\n\nconst kind = \"Alpha\"\n"), "names it"},
		{"Go code names the plural", code("pkg/register.go", "package pkg\n\nconst name = \"alphas\" + \".\" + group\n"), "names it"},
		{"vendored code names the kind", code("vendor/x/register.go", "package x\n\ntype Alpha struct{}\n"), "names it"},
		{"Python code names the kind", code("operator/main.py", "KIND = \"Alpha\"\n"), "names it"},
		{"compressed definition in Go", code("pkg/assets.go", gzipGo(crd("Alpha", "v1"))), "compressed"},
		{"example still defines it", code("examples/a.yaml", crd("Alpha", "v1")), ""},
		{"unreadable file under test", code("test/x.yaml", "kind: CustomResourceDefinition\n{{ x }}\n"), "scan is not clean"},
		{"remote chart dependency", code("charts/c/Chart.yaml", chart), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tg := synthTarget()
			out := runDefinitions(t, tg, synthIndex(tg), tc.repo, nil)
			if ids := definitionRuleIDs(out); len(ids) != 0 {
				t.Fatalf("rules %v", ids)
			}
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			if tc.why == "" {
				return
			}
			if p.Status != extract.PairDerived || len(proof.DefinitionRules) != 1 || !strings.Contains(proof.DefinitionRules[0].Withheld, tc.why) {
				t.Fatalf("pair %+v decisions %+v, want %q", p, proof.DefinitionRules, tc.why)
			}
		})
	}
}

func TestRemovedDefinitionTargetAndBounds(t *testing.T) {
	refused := func(t *testing.T, tg Target, ix customresources.Index, s synthRepo, set func(*Extractor), why string) {
		t.Helper()
		out := runDefinitions(t, tg, ix, s, set)
		if ids := definitionRuleIDs(out); len(ids) != 0 {
			t.Fatalf("rules %v", ids)
		}
		for _, p := range out.Manifest.Pairs {
			for _, d := range pairProof(t, p).DefinitionRules {
				if strings.Contains(d.Withheld, why) {
					return
				}
			}
		}
		t.Fatalf("no decision holds %q", why)
	}
	simple := definitionPair(tree(alphaBeta(), nil), tree(betaOnly(), nil))
	tg := synthTarget()
	t.Run("kind not owned", func(t *testing.T) {
		refused(t, tg, ownershipIndex([]string{"Beta"}), simple, nil, "not attributed")
	})
	t.Run("declared channel", func(t *testing.T) {
		c := synthTarget()
		c.DeclaredChannel = "standard"
		refused(t, c, synthIndex(c), simple, nil, "channel")
	})
	t.Run("other sets", func(t *testing.T) {
		refused(t, tg, synthIndex(tg), simple, func(x *Extractor) { x.otherSets = true }, "second sets")
	})
	t.Run("too many members", func(t *testing.T) {
		var vs []string
		for i := 1; i <= 64; i++ {
			vs = append(vs, fmt.Sprintf("v%d", i))
		}
		s := newSynth(
			release{"v1.0.0", tree(map[string]string{"a.yaml": crd("Alpha", vs...), "b.yaml": crd("Beta", "v1")}, nil)},
			release{"v1.0.1", tree(map[string]string{"a.yaml": crd("Alpha", "v65"), "b.yaml": crd("Beta", "v1")}, nil)},
			release{"v1.1.0", tree(betaOnly(), nil)},
		)
		refused(t, tg, synthIndex(tg), s, nil, "members")
	})
	t.Run("too many sources", func(t *testing.T) {
		var rs []release
		var vs []string
		for i := 0; i <= 8; i++ {
			vs = []string{fmt.Sprintf("v%d", i+1)}
			rs = append(rs, release{fmt.Sprintf("v1.0.%d", i), tree(map[string]string{"a.yaml": crd("Alpha", vs...), "b.yaml": crd("Beta", "v1")}, nil)})
		}
		rs = append(rs, release{"v1.1.0", tree(betaOnly(), nil)})
		refused(t, tg, synthIndex(tg), newSynth(rs...), nil, "sources")
	})
	t.Run("id too long", func(t *testing.T) {
		kind := "A" + strings.Repeat("a", 60)
		beta := crdIn(otherSynthGroup, "Beta", "v1")
		s := definitionPair(tree(map[string]string{"a.yaml": crdIn(otherSynthGroup, kind, "v1"), "b.yaml": beta}, nil), tree(map[string]string{"b.yaml": beta}, nil))
		refused(t, tg, synthIndex(tg), s, nil, "rule id")
	})
	t.Run("kind changes in the earlier line", func(t *testing.T) {
		changed := strings.Replace(crd("Alpha", "v1"), "kind: Alpha", "kind: Omega", 1)
		s := newSynth(
			release{"v1.0.0", tree(alphaBeta(), nil)},
			release{"v1.0.1", tree(map[string]string{"a.yaml": changed, "b.yaml": crd("Beta", "v1")}, nil)},
			release{"v1.1.0", tree(betaOnly(), nil)},
		)
		refused(t, tg, synthIndex(tg), s, nil, "changes group or kind")
	})
	t.Run("lines without a range", func(t *testing.T) {
		for _, component := range []string{"pkg:github/clastix/kamaji", "pkg:github/argoproj/argo-cd"} {
			c := synthTarget()
			c.Component = component
			want := lineattest.CalverComponent(component) || lineattest.PublishedLineComponent(component)
			if got := New(c).removedDefinitionTarget() != ""; got != want {
				t.Fatalf("%s refused %v, want %v", component, got, want)
			}
		}
		if !lineattest.CalverComponent("pkg:github/clastix/kamaji") {
			t.Fatal("the calendar case is not covered")
		}
		r := synthTarget()
		r.Remote = &Remote{}
		if New(r).removedDefinitionTarget() == "" {
			t.Fatal("remote target admitted")
		}
	})
}

// A version removal beside it keeps its own rule; an unreadable source at the
// later release withholds a pair whose only rules would be definition rules.
func TestRemovedDefinitionBesideOtherRules(t *testing.T) {
	tg := synthTarget()
	s := definitionPair(
		tree(map[string]string{"a.yaml": crd("Alpha", "v1"), "b.yaml": crd("Beta", "v1beta1", "v1"), "c.yaml": crdIn(otherSynthGroup, "Gamma", "v1")}, nil),
		tree(betaOnly(), nil))
	out := runDefinitions(t, tg, synthIndex(tg), s, nil)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	want := []string{alphaRuleID, "argo-cd.crd-version-removal.betas-synth-example-io.1-0-0-to-1-1-0"}
	slices.Sort(want)
	if !slices.Equal(p.Rules, want) || len(proof.DefinitionRules) != 2 || proof.Completeness.Attestable {
		t.Fatalf("pair %+v decisions %+v", p, proof.DefinitionRules)
	}

	ex := synthTarget(Exclusion{Path: "charts/c/", Copies: true, Reason: "chart copies of the listed definitions"})
	u := definitionPair(tree(alphaBeta(), nil), tree(betaOnly(), map[string]string{"charts/c/b.yaml": crd("Beta", "v1", "v2")}))
	out = runDefinitions(t, ex, synthIndex(ex), u, nil)
	p, _ = pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairWithheld || !strings.Contains(p.Reason, "may still be served there") || len(definitionRuleIDs(out)) != 0 {
		t.Fatalf("pair %+v", p)
	}
}
