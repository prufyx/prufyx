// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// Every refusal of definitionProof, one row per branch: no rule, the
// definition recorded with the reason, the pair not attestable. A row goes
// through a run where a run reaches the branch; the two a run cannot reach
// (the definition is not read at the last release that defines it, and no
// release of the later line is read: a pair whose anchor is not read
// completely is withheld before the proof) call the proof itself.
func TestRemovedDefinitionRefusals(t *testing.T) {
	onlyAlpha := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
	exclusion := []Exclusion{{Path: "test/crd.yaml", Repo: "github.com/argoproj/argo-cd", Reason: "a unit-test fixture of the definition, not a release manifest", Evidence: "Read: the file is named by no install surface."}}
	cases := []struct {
		name     string
		prepare  func(t *testing.T, tg *Target)
		repo     synthRepo
		exclude  []Exclusion
		withheld string
	}{
		{
			"the target installs from another repository", func(_ *testing.T, tg *Target) { tg.Remote = &Remote{FromLine: [2]int{9, 0}} }, betaPair(betaFrom(), onlyAlpha), nil,
			"the target installs from another repository from some line on",
		},
		{
			"the project ships a second install channel", func(_ *testing.T, tg *Target) { tg.DeclaredChannel = "standard" }, betaPair(betaFrom(), onlyAlpha), nil,
			"the project ships more than one install channel",
		},
		{
			"a calendar release line", func(t *testing.T, tg *Target) { t.Cleanup(lineattest.SetCalverComponentsForTest(tg.Component)) }, betaPair(betaFrom(), onlyAlpha), nil,
			"rules for calendar or published lines are not defined",
		},
		{
			// The kind of the definition changes at v1.0.1, a later patch of
			// the earlier line: the rules hold for the anchor pair only.
			"its kind differs between the releases of the earlier line", nil,
			newSynth(release{"v1.0.0", betaFrom()}, release{"v1.0.1", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": strings.Replace(crd("Beta", "v1"), "kind: Beta", "kind: Bravo", 1)}}, release{"v1.1.0", onlyAlpha}, release{"v1.1.1", onlyAlpha}),
			nil, "its group or kind differs between v1.0.1 and v1.0.0",
		},
		{
			// v1.1.1, a later release of the later line, holds a templated
			// listed file and is not read completely.
			"a later release of the later line is not read completely", nil,
			newSynth(release{"v1.0.0", betaFrom()}, release{"v1.1.0", onlyAlpha}, release{"v1.1.1", map[string]string{"deploy/crds/a.yaml": "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n{{ .Values.name }}\n"}}),
			nil, "v1.1.1 is not read completely",
		},
		{
			// v1.1.1 holds the definition under a reviewed exclusion: the
			// scan there is clean, and the definition is not gone.
			"a later release of the later line holds it under a reviewed exclusion", nil,
			newSynth(release{"v1.0.0", betaFrom()}, release{"v1.1.0", onlyAlpha}, release{"v1.1.1", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "test/crd.yaml": crd("Beta", "v1")}}),
			exclusion, "it is not established to be gone from the repository at v1.1.1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tg := fateSynthTarget()
			tg.Exclude = tc.exclude
			if tc.prepare != nil {
				tc.prepare(t, &tg)
			}
			repo := tc.repo
			if len(repo.tags) == 0 {
				repo = betaPair(betaFrom(), onlyAlpha)
			}
			out := runSynth(t, tg, repo)
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Status != extract.PairDerived {
				t.Fatalf("%s %q", p.Status, p.Reason)
			}
			if rules := fateRules(t, out); len(rules) != 0 {
				t.Fatalf("a rule: %s", rules[0].Rule.ID)
			}
			d := definitionOf(proof, "betas."+synthGroup)
			if d == nil || d.RuleMembers != nil || !strings.Contains(d.RuleWithheld, tc.withheld) {
				t.Fatalf("%s: %+v, want withheld with %q", tc.name, d, tc.withheld)
			}
			if proof.Completeness.Attestable || attestationStatus(p) == extract.PairAttested {
				t.Fatalf("attested with a removed definition that has no rule: %+v", proof.Completeness)
			}
		})
	}
	// The two branches a run cannot reach.
	tg := fateSynthTarget()
	x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup))
	pair := extract.VersionPair{From: "1.0.0", FromTag: "v1.0.0", To: "1.1.0", ToTag: "v1.1.0"}
	d := DefinitionRemoval{CRD: "betas." + synthGroup, FromTag: "v1.0.0"}
	if members, why := x.definitionProof(pair, d, nil, nil, map[string]bool{}); members != nil || !strings.Contains(why, "the definition is not read at v1.0.0, the last release that defines it") {
		t.Fatalf("not read at the last release that defines it: %v %q", members, why)
	}
	_, crds, err := parseFile("deploy/crds/b.yaml", []byte(crd("Beta", "v1")))
	must(t, err)
	fa := &tagState{tag: extract.Tag{Name: "v1.0.0", Commit: commitOf("v1.0.0")}, version: "1.0.0", inv: &Inventory{Complete: true, CRDs: crds}, byName: map[string]*CRD{}}
	fa.byName[crds[0].Name] = &fa.inv.CRDs[0]
	if members, why := x.definitionProof(pair, d, []*tagState{fa}, nil, map[string]bool{}); members != nil || !strings.Contains(why, "no release of the later line is read") {
		t.Fatalf("no release of the later line: %v %q", members, why)
	}
}
