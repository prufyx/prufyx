// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A target lists one hand-chosen file; a second file of the tree holds the
// same definitions at the earlier release and is a copy there, so what it
// holds at the later release is not asked
// (TestASameServingCopyIsNotAnUnlistedCarry, unlisted_definition_test.go).
// A file that at the later release serves other versions than the listed
// definition is not a copy but a conflict, and it keeps the pair from being
// attested by itself: the pair is withheld in the open tree, and the finding
// blocks attestation in a default-excluded directory. No unlisted loss is
// named for what the copy held at the earlier release.
func TestUnlistedFileServingOtherVersionsIsNotAttested(t *testing.T) {
	const listed = "artifacts/crds.yaml"
	alpha := crd("Alpha", "v1beta1", "v1")
	beta := crd("Beta", "v1")
	both := alpha + "---\n" + beta

	// run returns the pair, its proof and its attestation record, after
	// checking that the pair is not attested.
	run := func(t *testing.T, releases ...release) (extract.PairRecord, PairProof, extract.PairAttestation) {
		t.Helper()
		tg := attestingTarget()
		tg.Paths = []PathSpec{{Path: listed}}
		out := runSynth(t, tg, newSynth(releases...))
		p, proof := pairOf(t, out, "1.0.0", "1.1.0")
		var attestation extract.PairAttestation
		if p.Attestation != nil {
			attestation = *p.Attestation
		}
		t.Logf("pair=%s reason=%q attestation=%s %q rules=%d", p.Status, p.Reason, attestation.Status, attestation.Reason, len(p.Rules))
		if attestation.Status == extract.PairAttested || len(out.Attestations) != 0 {
			t.Errorf("line attested although something was removed between the releases (%d attestations, %d rules)", len(out.Attestations), len(p.Rules))
		}
		return p, proof, attestation
	}

	// The fixture is attestable when nothing changes.
	for _, unlisted := range []string{"kustomize/base/crds.yaml", "deploy/examples/crds.yaml"} {
		t.Run("unchanged/"+unlisted, func(t *testing.T) {
			tg := attestingTarget()
			tg.Paths = []PathSpec{{Path: listed}}
			files := map[string]string{listed: both, unlisted: both}
			out := runSynth(t, tg, newSynth(release{"v1.0.0", files}, release{"v1.1.0", files}))
			if a := pairAttestation(t, out, "1.0.0", "1.1.0"); a.Status != extract.PairAttested || len(out.Attestations) != 1 {
				t.Fatalf("unchanged pair %+v", a)
			}
		})
	}

	// Control: the same removal in the listed file is not attested.
	t.Run("control/definition removed from the listed file", func(t *testing.T) {
		run(t,
			release{"v1.0.0", map[string]string{listed: both}},
			release{"v1.1.0", map[string]string{listed: alpha}})
	})

	for _, place := range []struct{ name, path string }{
		{"open tree", "kustomize/base/crds.yaml"},
		{"default-excluded directory", "deploy/examples/crds.yaml"},
	} {
		before := release{"v1.0.0", map[string]string{listed: both, place.path: both}}
		for _, change := range []struct {
			name  string
			later map[string]string
		}{
			{"served version removed", map[string]string{listed: both, place.path: crd("Alpha", "v1") + "---\n" + beta}},
			{"version no longer served", map[string]string{listed: both, place.path: crd("Alpha", "v1beta1:off", "v1") + "---\n" + beta}},
		} {
			t.Run(place.name+"/"+change.name, func(t *testing.T) {
				p, proof, attestation := run(t, before, release{"v1.1.0", change.later})
				why := p.Reason + " " + attestation.Reason
				if !strings.Contains(why, "differently from the listed paths") && !strings.Contains(why, "found conflict") {
					t.Errorf("the refusal does not name the conflict: %q", why)
				}
				if hasReason(proof.Completeness, "outside the listed paths") {
					t.Errorf("what the copy held at the earlier release is named a loss: %+v", proof.Completeness)
				}
			})
		}
	}
}

// The other shapes of a copy's disappearance between the releases: the copy
// renamed, moved, turned unreadable, holding at the later release a subset of
// its definitions or a definition with other served flags, deleted under a
// reviewed exclusion, present only at releases between the anchors, removed
// in a later patch, or missing at the later anchor only. A copy is not an
// unlisted carry, so none of them is a loss: the pair is attested.
func TestUnlistedCopyDisappearingInAnyShapeIsNotALoss(t *testing.T) {
	const (
		listed = "artifacts/crds.yaml"
		open   = "kustomize/base/crds.yaml"
		other  = "kustomize/other/crds.yaml"
		dflt   = "deploy/examples/crds.yaml"
		rev    = "reviewed/crds.yaml"
	)
	alpha := crd("Alpha", "v1beta1", "v1")
	beta := crd("Beta", "v1")
	both := alpha + "---\n" + beta
	with := func(path, body string) map[string]string {
		if path == "" {
			return map[string]string{listed: both}
		}
		return map[string]string{listed: both, path: body}
	}
	reviewed := Exclusion{Path: "reviewed/", Reason: "fixtures", Evidence: "read"}

	for _, c := range []struct {
		name     string
		releases []release
	}{
		{"renamed", []release{{"v1.0.0", with(open, both)}, {"v1.1.0", with("kustomize/base/all.yaml", both)}}},
		{"moved", []release{{"v1.0.0", with(open, both)}, {"v1.1.0", with(other, both)}}},
		{"unreadable", []release{{"v1.0.0", with(open, both)}, {"v1.1.0", with(open, "{{ include \"x\" . }}\n")}}},
		{"unreadable in a default directory", []release{{"v1.0.0", with(dflt, both)}, {"v1.1.0", with(dflt, "a: [\n")}}},
		{"deleted under a reviewed exclusion", []release{{"v1.0.0", with(rev, both)}, {"v1.1.0", with("", "")}}},
		{"version dropped under a reviewed exclusion", []release{{"v1.0.0", with(rev, both)}, {"v1.1.0", with(rev, crd("Alpha", "v1") + "---\n" + beta)}}},
		{"added and removed within the earlier line", []release{{"v1.0.0", with("", "")}, {"v1.0.1", with(open, both)}, {"v1.0.2", with("", "")}, {"v1.1.0", with("", "")}}},
		{"added and removed within the later line", []release{{"v1.0.0", with("", "")}, {"v1.1.0", with("", "")}, {"v1.1.1", with(open, both)}, {"v1.1.2", with("", "")}}},
		{"removed in a later patch", []release{{"v1.0.0", with(dflt, both)}, {"v1.1.0", with(dflt, both)}, {"v1.1.1", with(dflt, alpha)}}},
		{"missing at the later anchor only", []release{{"v1.0.0", with(open, both)}, {"v1.1.0", with("", "")}, {"v1.1.1", with(open, both)}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tg := attestingTarget(reviewed)
			tg.Paths = []PathSpec{{Path: listed}}
			out := runSynth(t, tg, newSynth(c.releases...))
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			var a extract.PairAttestation
			if p.Attestation != nil {
				a = *p.Attestation
			}
			if a.Status != extract.PairAttested || len(out.Attestations) != 1 || p.Status != extract.PairDerived || !proof.From.Scan.Clean() || !proof.To.Scan.Clean() {
				t.Fatalf("a copy that disappears is named a loss: pair %s %q, attestation %+v (%d), completeness %+v", p.Status, p.Reason, a, len(out.Attestations), proof.Completeness)
			}
		})
	}
}

// What a file never carried is not asked of it, and a version a rule of the
// pair removes may leave a copy, or a file that serves other versions, with
// the listed file. What a copy holds at the later release is not asked either.
// A second loss beside a ruled one, in a file that is not a copy, is still
// refused.
func TestUnlistedCopyThatLostNothingStaysAttested(t *testing.T) {
	const (
		listed = "artifacts/crds.yaml"
		open   = "kustomize/base/crds.yaml"
		added  = "kustomize/other/crds.yaml"
		rev    = "reviewed/crds.yaml"
	)
	alpha := crd("Alpha", "v1beta1", "v1")
	alphaNew := crd("Alpha", "v1beta1:off", "v1")
	beta := crd("Beta", "v1")
	gamma := crd("Gamma", "v1beta1", "v1")
	both := alpha + "---\n" + beta

	for _, c := range []struct {
		name     string
		releases []release
		attested bool
		rules    int
	}{
		{"subset copy", []release{
			{"v1.0.0", map[string]string{listed: both, open: alpha}},
			{"v1.1.0", map[string]string{listed: both, open: alpha}},
		}, true, 0},
		{"copy that gains a definition", []release{
			{"v1.0.0", map[string]string{listed: both, open: alpha}},
			{"v1.1.0", map[string]string{listed: both, open: both}},
		}, true, 0},
		{"copy added at the later line", []release{
			{"v1.0.0", map[string]string{listed: both}},
			{"v1.1.0", map[string]string{listed: both}},
			{"v1.1.1", map[string]string{listed: both, added: both}},
		}, true, 0},
		{"version removed with the listed file", []release{
			{"v1.0.0", map[string]string{listed: both, open: both}},
			{"v1.1.0", map[string]string{listed: alphaNew + "---\n" + beta, open: alphaNew + "---\n" + beta}},
		}, true, 1},
		{"version removed with the listed file and a definition the copy loses", []release{
			{"v1.0.0", map[string]string{listed: both, open: both}},
			{"v1.1.0", map[string]string{listed: alphaNew + "---\n" + beta, open: alphaNew}},
		}, true, 1},
		{"version removed with the listed file and a version the copy loses", []release{
			{"v1.0.0", map[string]string{listed: both + "---\n" + gamma, rev: alpha + "---\n" + gamma}},
			{"v1.1.0", map[string]string{listed: alphaNew + "---\n" + beta + "---\n" + gamma, rev: alphaNew + "---\n" + crd("Gamma", "v1")}},
		}, true, 1},
		{"version removed with the listed file and a definition lost elsewhere", []release{
			{"v1.0.0", map[string]string{listed: both, "reviewed/extra.yaml": crd("Delta", "v1")}},
			{"v1.1.0", map[string]string{listed: alphaNew + "---\n" + beta}},
		}, false, 1},
		{"version removed with the listed file and a conflict that loses it too", []release{
			{"v1.0.0", map[string]string{listed: both, rev: crd("Alpha", "v1beta1", "v1", "v2")}},
			{"v1.1.0", map[string]string{listed: alphaNew + "---\n" + beta, rev: crd("Alpha", "v1", "v2")}},
		}, true, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			tg := attestingTarget(Exclusion{Path: "reviewed/", Reason: "fixtures", Evidence: "read"})
			tg.Paths = []PathSpec{{Path: listed}}
			out := runSynth(t, tg, newSynth(c.releases...))
			p, _ := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Attestation == nil || (p.Attestation.Status == extract.PairAttested) != c.attested || (len(out.Attestations) == 1) != c.attested || len(p.Rules) != c.rules {
				t.Fatalf("pair %s %q attestation %+v (%d), %d rules", p.Status, p.Reason, p.Attestation, len(out.Attestations), len(p.Rules))
			}
		})
	}
}
