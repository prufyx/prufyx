// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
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
