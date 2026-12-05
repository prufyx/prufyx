// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A target lists one hand-chosen file; a second file of the tree holds the
// same definitions and may be the one users install. A line must not be
// attested when the later line removes something from that second file only:
// an attestation states that the pair's rules are every removal of the line.
func TestRemovalAtUnlistedCopyIsNotAttested(t *testing.T) {
	const listed = "artifacts/crds.yaml"
	alpha := crd("Alpha", "v1beta1", "v1")
	beta := crd("Beta", "v1")
	both := alpha + "---\n" + beta

	run := func(t *testing.T, releases ...release) {
		t.Helper()
		tg := attestingTarget()
		tg.Paths = []PathSpec{{Path: listed}}
		out := runSynth(t, tg, newSynth(releases...))
		p, proof := pairOf(t, out, "1.0.0", "1.1.0")
		var attestation extract.PairAttestation
		if p.Attestation != nil {
			attestation = *p.Attestation
		}
		var findings []Finding
		var copies []string
		if proof.To != nil && proof.To.Scan != nil {
			findings, copies = proof.To.Scan.Findings, proof.To.Scan.Copies
		}
		t.Logf("pair=%s reason=%q attestation=%s %q rules=%d definitionsRemoved=%d later findings=%+v later copies=%v",
			p.Status, p.Reason, attestation.Status, attestation.Reason, len(p.Rules), len(proof.DefinitionsRemoved), findings, copies)
		if attestation.Status == extract.PairAttested || len(out.Attestations) != 0 {
			t.Errorf("line attested although the unlisted copy lost something (%d attestations, %d rules)", len(out.Attestations), len(p.Rules))
		}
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
			{"file deleted", map[string]string{listed: both}},
			{"one document removed", map[string]string{listed: both, place.path: alpha}},
			{"served version removed", map[string]string{listed: both, place.path: crd("Alpha", "v1") + "---\n" + beta}},
			{"version no longer served", map[string]string{listed: both, place.path: crd("Alpha", "v1beta1:off", "v1") + "---\n" + beta}},
		} {
			t.Run(place.name+"/"+change.name, func(t *testing.T) {
				run(t, before, release{"v1.1.0", change.later})
			})
		}
	}
}

// The other shapes of a loss: the copy renamed, moved or turned unreadable,
// lost under a reviewed exclusion, or present only at releases between the
// anchors. Each reason names the path and the definition.
func TestLossAtUnlistedCopyShapes(t *testing.T) {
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
		name, path, definition string
		releases               []release
	}{
		{"renamed", open, "betas.", []release{{"v1.0.0", with(open, both)}, {"v1.1.0", with("kustomize/base/all.yaml", both)}}},
		{"moved", open, "alphas.", []release{{"v1.0.0", with(open, both)}, {"v1.1.0", with(other, both)}}},
		{"unreadable", open, "betas.", []release{{"v1.0.0", with(open, both)}, {"v1.1.0", with(open, "{{ include \"x\" . }}\n")}}},
		{"unreadable in a default directory", dflt, "alphas.", []release{{"v1.0.0", with(dflt, both)}, {"v1.1.0", with(dflt, "a: [\n")}}},
		{"deleted under a reviewed exclusion", rev, "betas.", []release{{"v1.0.0", with(rev, both)}, {"v1.1.0", with("", "")}}},
		{"version dropped under a reviewed exclusion", rev, "alphas.", []release{{"v1.0.0", with(rev, both)}, {"v1.1.0", with(rev, crd("Alpha", "v1")+"---\n"+beta)}}},
		{"added and removed within the earlier line", open, "betas.", []release{{"v1.0.0", with("", "")}, {"v1.0.1", with(open, both)}, {"v1.0.2", with("", "")}, {"v1.1.0", with("", "")}}},
		{"added and removed within the later line", open, "alphas.", []release{{"v1.0.0", with("", "")}, {"v1.1.0", with("", "")}, {"v1.1.1", with(open, both)}, {"v1.1.2", with("", "")}}},
		{"removed in a later patch", dflt, "betas.", []release{{"v1.0.0", with(dflt, both)}, {"v1.1.0", with(dflt, both)}, {"v1.1.1", with(dflt, alpha)}}},
		{"missing at the later anchor only", open, "betas.", []release{{"v1.0.0", with(open, both)}, {"v1.1.0", with("", "")}, {"v1.1.1", with(open, both)}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tg := attestingTarget(reviewed)
			tg.Paths = []PathSpec{{Path: listed}}
			out := runSynth(t, tg, newSynth(c.releases...))
			p, _ := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Attestation == nil || p.Attestation.Status == extract.PairAttested || len(out.Attestations) != 0 {
				t.Fatalf("attestation %+v (%d)", p.Attestation, len(out.Attestations))
			}
			for _, want := range []string{c.path + ", outside the listed paths, no longer ", c.definition} {
				if !strings.Contains(p.Attestation.Reason, want) {
					t.Errorf("reason %q lacks %q", p.Attestation.Reason, want)
				}
			}
		})
	}
}

// What a file never carried is not asked of it, and a version a rule of the
// pair removes may leave a copy with the listed file. A second loss beside a
// ruled one is still refused.
func TestUnlistedCopyThatLostNothingStaysAttested(t *testing.T) {
	const (
		listed = "artifacts/crds.yaml"
		open   = "kustomize/base/crds.yaml"
		added  = "kustomize/other/crds.yaml"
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
		{"version removed with the listed file and a definition lost", []release{
			{"v1.0.0", map[string]string{listed: both, open: both}},
			{"v1.1.0", map[string]string{listed: alphaNew + "---\n" + beta, open: alphaNew}},
		}, false, 1},
		{"version removed with the listed file and another lost", []release{
			{"v1.0.0", map[string]string{listed: both + "---\n" + gamma, "reviewed/crds.yaml": alpha + "---\n" + gamma}},
			{"v1.1.0", map[string]string{listed: alphaNew + "---\n" + beta + "---\n" + gamma, "reviewed/crds.yaml": alphaNew + "---\n" + crd("Gamma", "v1")}},
		}, false, 1},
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
