// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A file that is a same-serving copy at the earlier release and, at the later
// release and at the same path, no longer serves a version it served before
// while the listed paths keep it is not attested: the copy is compared by path
// while the path still carries the definition. A copy that is deleted, renamed
// or moved is no loss (TestUnlistedCopyDisappearingInAnyShapeIsNotALoss).
func TestACopyThatDropsAServedVersionInPlaceIsRefused(t *testing.T) {
	const (
		listed = "artifacts/crds.yaml"
		rev    = "reviewed/crds.yaml"
	)
	alpha := crd("Alpha", "v1beta1", "v1")
	beta := crd("Beta", "v1")
	both := alpha + "---\n" + beta
	lostAlpha := "v1.1.0: " + rev + ", outside the listed paths, no longer serves " + synthGroup + "/v1beta1/Alpha of alphas." + synthGroup + ", which no rule of the pair removes"
	for _, c := range []struct {
		name string
		to   map[string]string
		want []string
	}{
		{"a served version dropped", map[string]string{listed: both, rev: crd("Alpha", "v1") + "---\n" + beta}, []string{lostAlpha}},
		{"a version no longer served", map[string]string{listed: both, rev: crd("Alpha", "v1beta1:off", "v1") + "---\n" + beta}, []string{lostAlpha}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, proof, a, attestations := unlistedPair(t, map[string]string{listed: both, rev: both}, c.to)
			if a.Status == extract.PairAttested || attestations != 0 || proof.Completeness == nil || !slices.Equal(proof.Completeness.Reasons, c.want) {
				t.Fatalf("pair %s, attestation %+v (%d), completeness %+v, want reasons %v", p.Status, a, attestations, proof.Completeness, c.want)
			}
		})
	}
	t.Run("deleted stays no loss", func(t *testing.T) {
		p, proof, a, attestations := unlistedPair(t, map[string]string{listed: both, rev: both}, map[string]string{listed: both})
		if !attestedOf(p, proof, a, attestations) {
			t.Fatalf("a deleted copy is named a loss: pair %s %q, completeness %+v", p.Status, p.Reason, proof.Completeness)
		}
	})
	t.Run("a path that still serves all stays no loss", func(t *testing.T) {
		p, proof, a, attestations := unlistedPair(t, map[string]string{listed: both, rev: both}, map[string]string{listed: both, rev: both})
		if !attestedOf(p, proof, a, attestations) {
			t.Fatalf("an unchanged copy is named a loss: pair %s %q, completeness %+v", p.Status, p.Reason, proof.Completeness)
		}
	})
}

// Two files carry a definition outside the listed paths; one drops a served
// version in place and the other keeps it. The comparison is by path while the
// path still carries the definition, so the drop is a loss although another
// file serves the version. A file that moved is compared by definition, and a
// version that another file takes over from a file that no longer carries the
// definition is no loss.
func TestADropInPlaceIsNotMaskedByAnotherCarrier(t *testing.T) {
	const (
		listed = "artifacts/crds.yaml"
		a      = "reviewed/a/crds.yaml"
		z      = "reviewed/z/crds.yaml"
		moved  = "reviewed/moved/crds.yaml"
	)
	alpha := crd("Alpha", "v1")
	delta := crd("Delta", "v1")
	wide := crd("Alpha", "v1", "v2") + "---\n" + delta
	narrow := alpha + "---\n" + delta
	t.Run("in place beside a carrier that keeps it", func(t *testing.T) {
		want := []string{"v1.1.0: " + a + ", outside the listed paths, no longer serves " + synthGroup + "/v2/Alpha of alphas." + synthGroup + ", which no rule of the pair removes"}
		p, proof, att, attestations := unlistedPair(t,
			map[string]string{listed: alpha, a: wide, z: wide},
			map[string]string{listed: alpha, a: narrow, z: wide})
		if att.Status == extract.PairAttested || attestations != 0 || proof.Completeness == nil || !slices.Equal(proof.Completeness.Reasons, want) {
			t.Fatalf("pair %s, attestation %+v (%d), completeness %+v, want reasons %v", p.Status, att, attestations, proof.Completeness, want)
		}
	})
	t.Run("moved, the version kept by the file at the other path", func(t *testing.T) {
		p, proof, att, attestations := unlistedPair(t,
			map[string]string{listed: alpha, a: wide},
			map[string]string{listed: alpha, moved: wide})
		if !attestedOf(p, proof, att, attestations) {
			t.Fatalf("a moved file is named a loss: pair %s %q, completeness %+v", p.Status, p.Reason, proof.Completeness)
		}
	})
	t.Run("a file gone, the version kept by another", func(t *testing.T) {
		p, proof, att, attestations := unlistedPair(t,
			map[string]string{listed: alpha, a: wide, z: wide},
			map[string]string{listed: alpha, z: wide})
		if !attestedOf(p, proof, att, attestations) {
			t.Fatalf("a deleted duplicate is named a loss: pair %s %q, completeness %+v", p.Status, p.Reason, proof.Completeness)
		}
	})
}

// The drop in place that turns the file into a same-serving copy of the listed
// definition is a loss too: the path still carries the definition, and the
// other carrier serving the version does not make up for it. A version that a
// rule of the pair removes is no loss, however the file ends up.
func TestADropInPlaceThatBecomesACopyIsRefused(t *testing.T) {
	const (
		listed = "artifacts/crds.yaml"
		a      = "reviewed/a/crds.yaml"
		z      = "reviewed/z/crds.yaml"
	)
	t.Run("narrowed to the listed serving beside a carrier that keeps it", func(t *testing.T) {
		alpha := crd("Alpha", "v1")
		wide := crd("Alpha", "v1", "v2")
		want := []string{"v1.1.0: " + a + ", outside the listed paths, no longer serves " + synthGroup + "/v2/Alpha of alphas." + synthGroup + ", which no rule of the pair removes"}
		p, proof, att, attestations := unlistedPair(t,
			map[string]string{listed: alpha, a: wide, z: wide},
			map[string]string{listed: alpha, a: alpha, z: wide})
		if att.Status == extract.PairAttested || attestations != 0 || proof.Completeness == nil || !slices.Equal(proof.Completeness.Reasons, want) {
			t.Fatalf("pair %s, attestation %+v (%d), completeness %+v, want reasons %v", p.Status, att, attestations, proof.Completeness, want)
		}
	})
	t.Run("a version a rule of the pair removes stays no loss", func(t *testing.T) {
		alpha := crd("Alpha", "v1beta1", "v1")
		alphaNew := crd("Alpha", "v1beta1:off", "v1")
		both := alpha + "---\n" + crd("Beta", "v1")
		p, proof, att, attestations := unlistedPair(t,
			map[string]string{listed: alpha, a: both, z: both},
			map[string]string{listed: alphaNew, a: alphaNew, z: both})
		if !attestedOf(p, proof, att, attestations) {
			t.Fatalf("a ruled version is named a loss: pair %s %q, completeness %+v", p.Status, p.Reason, proof.Completeness)
		}
	})
}
