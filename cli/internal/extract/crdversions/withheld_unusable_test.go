// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"regexp"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

var commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

// usableProof mirrors the rule that refuses a usable withheld pair.
func usableProof(p extract.PairRecord, proof PairProof) bool {
	return p.Proof != nil && proof.From != nil && proof.To != nil
}

// A withheld pair writes no usable proof: whatever the site, one side of the
// proof is missing (the earlier inventory once the later one is read), while
// the pair keeps its well-formed commits.
func TestWithheldProofIsNotUsable(t *testing.T) {
	alpha := crd("Alpha", "v1beta1", "v1")
	later := crd("Alpha", "v1beta1:off", "v1")
	const helper = "charts/x/templates/_helpers.tpl"
	helperTo := map[string]string{
		"deploy/crds/a.yaml":           later,
		"charts/x/templates/crds.yaml": "{{ template \"x.crd\" . }}\n",
	}
	helperTo[helper] = "{{- define \"x.crd\" }}\n" + alpha + "{{- end }}\n"
	foreign := ownershipIndex([]string{"Beta"}, customresources.Project{Slug: "other", Groups: []customresources.Group{{Name: synthGroup, Kinds: []string{"Alpha"}}}})
	calendar := synthTarget()
	calendar.Project, calendar.Component, calendar.Repo, calendar.FactProject = "kamaji", "pkg:github/clastix/kamaji", "github.com/clastix/kamaji", "kamaji"
	calendar.ReleaseScheme, calendar.TagPrefixes, calendar.MinFrom = SchemeCalverEdge, nil, [2]int{26, 3}

	cases := []struct {
		name   string
		run    func(t *testing.T) (extract.PairRecord, PairProof)
		reason string
	}{
		{name: "later tag incomplete", reason: "at v1.1.0: ", run: func(t *testing.T) (extract.PairRecord, PairProof) {
			from := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Beta", "v1")}
			to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": legacyVersionOnly("Alpha", "v1beta1"), "deploy/crds/c.yaml": crd("Beta", "v1")}
			return pairOf(t, ownershipRun(t, synthTarget(), newSynth(release{"v1.0.0", from}, release{"v1.1.0", to}), foreign), "1.0.0", "1.1.0")
		}},
		{name: "earlier tag incomplete", reason: "at v1.0.0: ", run: func(t *testing.T) (extract.PairRecord, PairProof) {
			from := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": legacyVersionOnly("Alpha", "v1beta1"), "deploy/crds/c.yaml": crd("Beta", "v1")}
			to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Beta", "v1")}
			return pairOf(t, ownershipRun(t, synthTarget(), newSynth(release{"v1.0.0", from}, release{"v1.1.0", to}), foreign), "1.0.0", "1.1.0")
		}},
		{name: "defined differently from the listed paths", reason: "bundle.yaml defines alphas.synth.example.io differently", run: func(t *testing.T) (extract.PairRecord, PairProof) {
			from := map[string]string{"deploy/crds/a.yaml": alpha}
			to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "bundle.yaml": alpha}
			return pairOf(t, runSynth(t, synthTarget(), newSynth(release{"v1.0.0", from}, release{"v1.1.0", to})), "1.0.0", "1.1.0")
		}},
		{name: "defined twice", reason: "alphas.synth.example.io", run: func(t *testing.T) (extract.PairRecord, PairProof) {
			from := map[string]string{"deploy/crds/a.yaml": alpha}
			to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), "deploy/crds/b.yaml": crd("Alpha", "v1")}
			return pairOf(t, runSynth(t, synthTarget(), newSynth(release{"v1.0.0", from}, release{"v1.1.0", to})), "1.0.0", "1.1.0")
		}},
		{name: "unread source at the later anchor", reason: helper, run: func(t *testing.T) (extract.PairRecord, PairProof) {
			from := map[string]string{"deploy/crds/a.yaml": alpha}
			return pairOf(t, runSynth(t, attestingTarget(), newSynth(release{"v1.0.0", from}, release{"v1.1.0", helperTo})), "1.0.0", "1.1.0")
		}},
		{name: "calendar removal", reason: "release scheme", run: func(t *testing.T) (extract.PairRecord, PairProof) {
			s := newSynth(release{"26.3.1-edge", map[string]string{"deploy/crds/a.yaml": alpha}}, release{"26.4.1-edge", map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}})
			return pairOf(t, ownershipRun(t, calendar, s, customresources.NewIndex(nil)), "26.3.1", "26.4.1")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, proof := tc.run(t)
			if p.Status != extract.PairWithheld || !strings.Contains(p.Reason, tc.reason) || len(p.Rules) != 0 {
				t.Fatalf("pair %s %q rules %v, want withheld with %q", p.Status, p.Reason, p.Rules, tc.reason)
			}
			if p.Proof == nil {
				t.Fatal("withheld pair has no proof")
			}
			if tc.name == "earlier tag incomplete" {
				// The later tag was never read: the earlier inventory is the diagnostic.
				if proof.From == nil || proof.To != nil {
					t.Fatalf("from %v to %v", proof.From != nil, proof.To != nil)
				}
			} else if proof.To == nil || proof.To.Tag == "" || proof.From != nil {
				// The later inventory with its findings stays; the earlier one is not written.
				t.Fatalf("withheld pair keeps from %v and to %+v", proof.From != nil, proof.To)
			}
			if usableProof(p, proof) {
				t.Fatal("withheld pair has a usable proof")
			}
			if !commitRE.MatchString(p.FromCommit) || !commitRE.MatchString(p.ToCommit) {
				t.Fatalf("pair commits changed: %q %q", p.FromCommit, p.ToCommit)
			}
		})
	}
}
