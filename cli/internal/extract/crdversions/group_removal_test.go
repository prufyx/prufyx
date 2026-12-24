// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"encoding/json"
	"os"
	"slices"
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
	checkGroupRemoval(t, tg, groupOwnership(tg, "traefik.containo.us", "traefik.io"))
}

func TestGroupRemovalGrafanaOperator(t *testing.T) {
	tg := target(t, "grafana-operator")
	// The reviewed floor is above the removal; lower it for this run only.
	tg.MinFrom = [2]int{4, 10}
	checkGroupRemoval(t, tg, groupOwnership(tg, "integreatly.org", "grafana.integreatly.org"))
}

// The reviewed target files and ownership table must reach both removals.
func TestGroupRemovalReviewedInputs(t *testing.T) {
	ix := customresources.DefaultIndex()
	for _, tc := range []struct {
		project, group, kind string
		from                 [2]int
	}{
		{"traefik", "traefik.containo.us", "IngressRoute", [2]int{2, 11}},
		{"grafana-operator", "integreatly.org", "GrafanaDashboard", [2]int{4, 10}},
	} {
		tg, ok := TargetFor(tc.project)
		switch {
		case !ok:
			t.Errorf("%s: no target", tc.project)
		case tg.MinFrom[0] > tc.from[0] || (tg.MinFrom[0] == tc.from[0] && tg.MinFrom[1] > tc.from[1]):
			t.Errorf("%s: minFrom %d.%d is above the removal from %d.%d", tc.project, tg.MinFrom[0], tg.MinFrom[1], tc.from[0], tc.from[1])
		}
		if owner, attr := ix.OwnerOf(tc.group, tc.kind); attr != customresources.Owned || owner != tc.project {
			t.Errorf("%s: the table does not assign %s/%s to it", tc.project, tc.group, tc.kind)
		}
	}
}
