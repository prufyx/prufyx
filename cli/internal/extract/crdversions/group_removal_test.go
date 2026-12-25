// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Two projects removed a whole API group in a major release: Traefik
// (traefik.containo.us at 3.0.0) and grafana-operator (integreatly.org at
// 5.0.0). The fixtures are their own CRD files at the two releases, so the
// served versions of each release come from the project itself. See
// testdata/group-removal/PROVENANCE.txt.

const groupRemovalRoot = "testdata/group-removal"

type groupRemoval struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Removed []struct {
		CRD       string `json:"crd"`
		Member    string `json:"member"`
		Successor string `json:"successor"`
	} `json:"removed"`
}

// groupOwnership assigns both the old and the new API group to the project.
// The reviewed table may not hold them yet (see
// TestGroupRemovalReviewedInputs).
func groupOwnership(tg Target, groups ...string) customresources.Index {
	p := customresources.Project{Slug: tg.Project}
	for _, g := range groups {
		p.Groups = append(p.Groups, customresources.Group{Name: g})
	}
	return customresources.NewIndex([]customresources.Project{p})
}

// checkGroupRemoval runs the extractor over the two releases and requires,
// for every definition of the removed group, one rule that forbids its served
// version in the target apply set.
func checkGroupRemoval(t *testing.T, tg Target, ix customresources.Index) {
	t.Helper()
	raw, err := os.ReadFile(groupRemovalRoot + "/expected-" + tg.Project + ".json")
	must(t, err)
	var want groupRemoval
	must(t, json.Unmarshal(raw, &want))
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	src := extract.FixtureReader{Root: groupRemovalRoot}
	out, err := extract.Run(context.Background(), New(tg).WithIndex(ix), src, src, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)

	// What the releases' own files say: both inventories are complete and
	// exactly these definitions are gone.
	pair, proof := pairOf(t, out, want.From, want.To)
	if pair.Status != extract.PairDerived || proof.From == nil || !proof.From.Complete || proof.To == nil || !proof.To.Complete {
		t.Fatalf("pair %s %q", pair.Status, pair.Reason)
	}
	if len(proof.DefinitionsRemoved) != len(want.Removed) {
		t.Fatalf("definitions removed %+v, want %d", proof.DefinitionsRemoved, len(want.Removed))
	}
	for i, w := range want.Removed {
		d := proof.DefinitionsRemoved[i]
		if d.CRD != w.CRD || !slices.Equal(d.Members, []string{w.Member}) || (w.Successor != "" && d.Successor != w.Successor) {
			t.Fatalf("definition removed %+v, want %+v", d, w)
		}
	}
	// A removed definition never lets the pair be attested.
	if proof.Completeness == nil || proof.Completeness.Attestable || len(out.Attestations) != 0 {
		t.Fatalf("attested: %+v", proof.Completeness)
	}

	// The expected output: one rule for each removed definition.
	got := map[string]extract.Entry{}
	for _, e := range out.Entries {
		if e.Rule.SetCondition == nil || len(e.Rule.SetCondition.Members) != 1 {
			t.Fatalf("unexpected rule %+v", e.Rule)
		}
		got[e.Rule.SetCondition.Members[0]] = e
	}
	for _, w := range want.Removed {
		e, ok := got[w.Member]
		if !ok {
			t.Errorf("no rule forbids %s from %s to %s", w.Member, want.From, want.To)
			continue
		}
		r := e.Rule
		if r.Operator != "forbid_set_member" || r.ReasonCode != reasonCode || r.Subject.Component != tg.Component || r.Subject.From != want.From || r.Subject.To != want.To || r.SetCondition.Side != "proposed" || r.SetCondition.FactID != tg.FactID() {
			t.Errorf("rule for %s: %+v", w.Member, r)
		}
	}
	// Nothing else is forbidden: the groups that stay are not removals.
	if len(out.Entries) != len(want.Removed) {
		t.Errorf("%d rules, want %d", len(out.Entries), len(want.Removed))
	}
}

func TestGroupRemovalTraefik(t *testing.T) {
	name := TargetFileName("traefik")
	raw, err := os.ReadFile(groupRemovalRoot + "/" + name)
	must(t, err)
	tg, err := LoadTarget(name, raw)
	must(t, err)
	tg.RemovedGroupRules = true
	checkGroupRemoval(t, tg, groupOwnership(tg, "traefik.containo.us", "traefik.io"))
}

func TestGroupRemovalGrafanaOperator(t *testing.T) {
	tg := target(t, "grafana-operator")
	// The reviewed floor is above the removal; lower it for this run only.
	tg.MinFrom = [2]int{4, 10}
	tg.RemovedGroupRules = true
	checkGroupRemoval(t, tg, groupOwnership(tg, "integreatly.org", "grafana.integreatly.org"))
}

// The rules for removed groups are not switched on: no reviewed target asks
// for them, so no published run derives one.
func TestGroupRemovalIsNotSwitchedOn(t *testing.T) {
	for _, tg := range Targets {
		if tg.RemovedGroupRules {
			t.Errorf("%s: removedGroupRules is set", tg.Project)
		}
	}
}

const (
	oldGroup = "old.synth.io"
	newGroup = "new.synth.io"
)

// groupCRD renders one definition of a group; version is "v1" or "v1:off".
func groupCRD(group, kind, version string) string {
	return strings.ReplaceAll(crd(kind, version), synthGroup, group)
}

// Every condition of a removed group rule, one at a time.
func TestGroupRemovalNoRule(t *testing.T) {
	oldWidget := groupCRD(oldGroup, "Widget", "v1")
	newWidget := groupCRD(newGroup, "Widget", "v1")
	later := func(extra map[string]string) map[string]string {
		files := map[string]string{"deploy/crds/new.yaml": newWidget}
		for p, c := range extra {
			files[p] = c
		}
		return files
	}
	first := release{tag: "v1.0.0", files: map[string]string{"deploy/crds/old.yaml": oldWidget}}
	for _, tc := range []struct {
		name     string
		target   func(*Target)
		releases []release
		rules    int
	}{
		{name: "the group is gone", releases: []release{first, {"v2.0.0", later(nil)}}, rules: 1},
		{name: "switched off", target: func(tg *Target) { tg.RemovedGroupRules = false }, releases: []release{first, {"v2.0.0", later(nil)}}},
		{name: "a later patch still defines the group", releases: []release{first, {"v2.0.0", later(nil)}, {"v2.0.1", later(map[string]string{"deploy/crds/other.yaml": groupCRD(oldGroup, "Gadget", "v1:off")})}}},
		{name: "not line-wide", releases: []release{first, {"v2.0.0", later(map[string]string{"deploy/crds/more.yaml": groupCRD(newGroup, "Gizmo", "v1")})}, {"v2.0.1", later(nil)}}},
		{name: "unclean scan", releases: []release{first, {"v2.0.0", later(map[string]string{"deploy/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n- https://github.com/other/project//config/crd?ref=v1.0.0\n"})}}},
		{name: "a channel defines the group", target: func(tg *Target) {
			tg.DeclaredChannel = "standard"
			tg.Channels = []Channel{{Name: "extra", Paths: []PathSpec{{Path: "deploy/extra.yaml"}}}}
		}, releases: []release{
			{"v1.0.0", map[string]string{"deploy/crds/old.yaml": oldWidget, "deploy/extra.yaml": oldWidget}},
			{"v2.0.0", later(map[string]string{"deploy/extra.yaml": groupCRD(oldGroup, "Gadget", "v1:off")})},
		}},
		{name: "a later release without definitions", releases: []release{first, {"v2.0.0", map[string]string{"README.md": "gone\n"}}}},
		{name: "an APIService for the group", releases: []release{first, {"v2.0.0", later(map[string]string{"deploy/apiservice.yaml": "apiVersion: apiregistration.k8s.io/v1\nkind: APIService\nmetadata:\n  name: v1.old.synth.io\nspec:\n  group: old.synth.io\n  version: v1\n"})}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tg := synthTarget()
			tg.RemovedGroupRules = true
			if tc.target != nil {
				tc.target(&tg)
			}
			s := newSynth(tc.releases...)
			repo, err := extract.ParseRepo(tg.Repo)
			must(t, err)
			e := New(tg).WithIndex(groupOwnership(tg, newGroup, oldGroup))
			out, err := extract.Run(context.Background(), e, ReleaseTags(e, s), s, extract.Options{Repo: repo, DerivedAt: derivedAt})
			must(t, err)
			var got []string
			for _, entry := range out.Entries {
				got = append(got, entry.Rule.ID)
			}
			if len(got) != tc.rules {
				t.Fatalf("%d rules, want %d: %v; pairs %+v", len(got), tc.rules, got, out.Manifest.Pairs)
			}
		})
	}
}
