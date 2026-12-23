// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The texts of the checks that can keep a line from being attested.
const (
	whyRemote       = "installs from another repository"
	whyChannels     = "more than one install channel"
	whyOff          = "attest is off"
	whyFamily       = "family does not cover"
	whyComplete     = "the derivation does not establish the whole lines"
	whyCensus       = "install profile source census is incomplete"
	whyCensusNotRun = "install profile source census was not evaluated"
)

// A pair that is not attested names every check that keeps it from being
// attested, and no other; a pair that is attested has no reason. Which pairs
// attest is fixed here by hand, one row each.
func TestNotAttestedNamesEveryReason(t *testing.T) {
	alpha := crd("Alpha", "v1beta1", "v1")
	quiet := map[string]string{"deploy/crds/a.yaml": alpha}
	extra := map[string]string{"deploy/crds/a.yaml": alpha, "deploy/other.yaml": crd("Beta", "v1")}
	two := func(from, to string, files map[string]string) []release {
		return []release{{from, files}, {to, files}}
	}
	noRowOff := communityNoRow()
	noRowOff.Attest = false
	remoteOff := synthTarget()
	// A line far above the releases: every release is still read here.
	remoteOff.Remote = &Remote{FromLine: [2]int{900, 0}}
	channels := channelTarget()
	app := func(versions ...string) string {
		return strings.ReplaceAll(crd("Application", versions...), synthGroup, "argoproj.io")
	}
	worlds := func(from, to string, ha string) []release {
		w := channelWorld(map[string]string{"a.yaml": app("v1alpha1")}, map[string]string{"a.yaml": ha})
		a, b := w, w
		a.tag, b.tag = from, to
		return []release{a, b}
	}
	profile := channelTarget()
	profile.Attest, profile.ProfileAttestation = true, true
	dirty := worlds("v1.0.0", "v1.1.0", app("v1alpha1"))
	for i := range dirty {
		files := map[string]string{"other/beta.yaml": crd("Beta", "v1")}
		for p, c := range dirty[i].files {
			files[p] = c
		}
		dirty[i].files = files
	}
	all := []string{whyRemote, whyChannels, whyOff, whyFamily, whyComplete, whyCensus, whyCensusNotRun, "found extra", "major hop", "is not the minor line after"}
	cases := map[string]struct {
		tg       Target
		releases []release
		from, to string
		// want lists the texts of the reason, in order; none means attested.
		want []string
	}{
		"attested":                      {attestingTarget(), two("v1.0.0", "v1.1.0", quiet), "1.0.0", "1.1.0", nil},
		"attest off only":               {synthTarget(), two("v1.0.0", "v1.1.0", quiet), "1.0.0", "1.1.0", []string{whyOff}},
		"attest off and a scan finding": {synthTarget(), two("v1.0.0", "v1.1.0", extra), "1.0.0", "1.1.0", []string{whyOff, whyComplete, "found extra"}},
		"scan finding only":             {attestingTarget(), two("v1.0.0", "v1.1.0", extra), "1.0.0", "1.1.0", []string{whyComplete, "found extra"}},
		// The hop is a completeness reason and is named once.
		"attest off and a major hop":       {synthTarget(), two("v1.9.0", "v2.0.0", quiet), "1.9.0", "2.0.0", []string{whyOff, whyComplete, "major hop"}},
		"attest off and no family":         {noRowOff, two("v1.0.0", "v1.1.0", quiet), "1.0.0", "1.1.0", []string{whyOff, whyFamily}},
		"remote and attest off":            {remoteOff, two("v1.0.0", "v1.1.0", quiet), "1.0.0", "1.1.0", []string{whyRemote, whyOff}},
		"channels and attest off":          {channels, worlds("v1.0.0", "v1.1.0", app("v1alpha1")), "1.0.0", "1.1.0", []string{whyChannels, whyOff}},
		"profile attested":                 {profile, worlds("v1.0.0", "v1.1.0", app("v1alpha1")), "1.0.0", "1.1.0", nil},
		"profile census fails":             {profile, worlds("v1.0.0", "v1.1.0", app("v1alpha1:off")), "1.0.0", "1.1.0", []string{whyCensus}},
		"profile census fails and a hop":   {profile, worlds("v1.9.0", "v2.0.0", app("v1alpha1:off")), "1.9.0", "2.0.0", []string{whyComplete, "major hop", whyCensus}},
		"profile census cannot be decided": {profile, dirty, "1.0.0", "1.1.0", []string{whyComplete, "found extra", whyCensusNotRun}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out := runSynth(t, tc.tg, newSynth(tc.releases...))
			p, _ := pairOf(t, out, tc.from, tc.to)
			a := pairAttestation(t, out, tc.from, tc.to)
			if p.Status != extract.PairDerived {
				t.Fatalf("pair %s %q", p.Status, p.Reason)
			}
			if tc.want == nil {
				if a.Status != extract.PairAttested || a.Reason != "" || len(out.Attestations) != 1 {
					t.Fatalf("want attested, got %+v (%d attestations)", a, len(out.Attestations))
				}
				return
			}
			if a.Status != extract.PairNotAttested || len(out.Attestations) != 0 {
				t.Fatalf("want not attested, got %+v (%d attestations)", a, len(out.Attestations))
			}
			rest := a.Reason
			for _, w := range tc.want {
				i := strings.Index(rest, w)
				if i < 0 {
					t.Fatalf("reason %q does not name %q, in this order: %q", a.Reason, w, tc.want)
				}
				rest = rest[i+len(w):]
			}
			for _, other := range all {
				named := false
				for _, w := range tc.want {
					named = named || w == other
				}
				// The hop line repeats nothing the completeness reasons say.
				if !named && strings.Contains(a.Reason, other) {
					t.Fatalf("reason %q names %q", a.Reason, other)
				}
			}
		})
	}
}
