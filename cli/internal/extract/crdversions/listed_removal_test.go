// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A definition name of the listed paths that is gone at the later line takes
// its objects' definition with it, even when every member it served is still
// served or it served none. A line must not be attested then.
func TestRemovalAtListedPathIsNotAttested(t *testing.T) {
	const listed = "artifacts/crds.yaml"
	alpha := crd("Alpha", "v1")
	renamed := strings.ReplaceAll(alpha, "alphas", "alphaz")
	beta := crd("Beta", "v1")
	unserved := crd("Gamma", "v1:off")
	join := func(docs ...string) map[string]string {
		return map[string]string{listed: strings.Join(docs, "---\n")}
	}

	for _, c := range []struct {
		name     string
		releases []release
	}{
		{"plural renamed", []release{{"v1.0.0", join(alpha, beta)}, {"v1.1.0", join(renamed, beta)}}},
		{"definition with no served version deleted", []release{{"v1.0.0", join(alpha, unserved)}, {"v1.1.0", join(alpha)}}},
		{"plural renamed at a later patch", []release{{"v1.0.0", join(alpha, beta)}, {"v1.1.0", join(alpha, beta)}, {"v1.1.1", join(renamed, beta)}}},
		{"unserved definition deleted at a later patch", []release{{"v1.0.0", join(alpha, unserved)}, {"v1.1.0", join(alpha, unserved)}, {"v1.1.1", join(alpha)}}},
		{"unserved definition only at an earlier patch", []release{{"v1.0.0", join(alpha)}, {"v1.0.1", join(alpha, unserved)}, {"v1.1.0", join(alpha)}}},
		{"definition added and removed within the later line", []release{{"v1.0.0", join(alpha)}, {"v1.1.0", join(alpha)}, {"v1.1.1", join(alpha, beta)}, {"v1.1.2", join(alpha)}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tg := attestingTarget()
			tg.Paths = []PathSpec{{Path: listed}}
			out := runSynth(t, tg, newSynth(c.releases...))
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			var attestation extract.PairAttestation
			if p.Attestation != nil {
				attestation = *p.Attestation
			}
			t.Logf("pair=%s reason=%q attestation=%s %q rules=%d definitionsRemoved=%d", p.Status, p.Reason, attestation.Status, attestation.Reason, len(p.Rules), len(proof.DefinitionsRemoved))
			if attestation.Status == extract.PairAttested || len(out.Attestations) != 0 {
				t.Errorf("line attested although a definition of the listed paths is gone (%d attestations, %d rules)", len(out.Attestations), len(p.Rules))
			}
			// Either account of the loss names the definition.
			if len(proof.DefinitionsRemoved) == 0 && !strings.Contains(attestation.Reason, " is no longer defined under the listed paths") {
				t.Errorf("reason %q does not name the loss", attestation.Reason)
			}
		})
	}
}

// What the listed paths never lost is not asked of them: unchanged files, a
// definition gained and kept, one that serves nothing and stays, a version a
// rule of the pair removes, and a loss before the earlier line.
func TestListedPathThatLostNothingStaysAttested(t *testing.T) {
	const listed = "artifacts/crds.yaml"
	alpha := crd("Alpha", "v1beta1", "v1")
	alphaNew := crd("Alpha", "v1beta1:off", "v1")
	beta := crd("Beta", "v1")
	unserved := crd("Gamma", "v1:off")
	join := func(docs ...string) map[string]string {
		return map[string]string{listed: strings.Join(docs, "---\n")}
	}

	for _, c := range []struct {
		name     string
		rules    int
		releases []release
	}{
		{"unchanged", 0, []release{{"v1.0.0", join(alpha, beta)}, {"v1.1.0", join(alpha, beta)}}},
		{"unchanged unserved definition", 0, []release{{"v1.0.0", join(alpha, unserved)}, {"v1.1.0", join(alpha, unserved)}}},
		{"definition added at the later line and kept", 0, []release{{"v1.0.0", join(alpha)}, {"v1.1.0", join(alpha, beta)}, {"v1.1.1", join(alpha, beta)}}},
		{"definition added at a later patch and kept", 0, []release{{"v1.0.0", join(alpha)}, {"v1.1.0", join(alpha)}, {"v1.1.1", join(alpha, unserved)}}},
		{"documents reordered", 0, []release{{"v1.0.0", join(alpha, beta)}, {"v1.1.0", join(beta, alpha)}}},
		{"version removed with a rule", 1, []release{{"v1.0.0", join(alpha, beta)}, {"v1.1.0", join(alphaNew, beta)}}},
		{"definition gone before the earlier line", 0, []release{{"v0.9.0", join(alpha, beta)}, {"v1.0.0", join(alpha)}, {"v1.1.0", join(alpha)}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tg := attestingTarget()
			tg.Paths = []PathSpec{{Path: listed}}
			out := runSynth(t, tg, newSynth(c.releases...))
			p, _ := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Attestation == nil || p.Attestation.Status != extract.PairAttested || len(p.Rules) != c.rules {
				t.Fatalf("pair %s %q attestation %+v, %d rules", p.Status, p.Reason, p.Attestation, len(p.Rules))
			}
		})
	}
}
