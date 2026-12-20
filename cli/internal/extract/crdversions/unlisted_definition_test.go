// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// unlistedPair runs the pair 1.0.0 -> 1.1.0 of a target that lists one file
// and reviews the directory reviewed/, with the files of each release beside
// it: the pair, its proof, its attestation record and the number of line
// attestations written.
func unlistedPair(t *testing.T, from, to map[string]string) (extract.PairRecord, PairProof, *extract.PairAttestation, int) {
	t.Helper()
	const listed = "artifacts/crds.yaml"
	tg := attestingTarget(Exclusion{Path: "reviewed/", Reason: "fixtures", Evidence: "read"})
	tg.Paths = []PathSpec{{Path: listed}}
	out := runSynth(t, tg, newSynth(release{"v1.0.0", from}, release{"v1.1.0", to}))
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	a := pairAttestation(t, out, "1.0.0", "1.1.0")
	return p, proof, a, len(out.Attestations)
}

// attestedOf reports whether the pair is derived, attested with one line
// attestation, and its scan is clean at both releases.
func attestedOf(p extract.PairRecord, proof PairProof, a *extract.PairAttestation, attestations int) bool {
	return a.Status == extract.PairAttested && attestations == 1 && p.Status == extract.PairDerived &&
		proof.Completeness != nil && proof.Completeness.Attestable &&
		proof.From != nil && proof.From.Scan != nil && proof.From.Scan.Clean() &&
		proof.To != nil && proof.To.Scan != nil && proof.To.Scan.Clean()
}

// A copy is not an unlisted carry. A file outside the listed paths whose every
// definition has the versions and served flags of the listed paths is never
// the only place of a served version, so what it holds at a later release
// says nothing: a same-serving copy deleted between the releases leaves the
// pair attested, wherever it lay. The scan still lists it as a copy at the
// release that holds it.
func TestASameServingCopyIsNotAnUnlistedCarry(t *testing.T) {
	const listed = "artifacts/crds.yaml"
	both := crd("Alpha", "v1beta1", "v1") + "---\n" + crd("Beta", "v1")
	for _, c := range []struct {
		name, path string
		exclude    []Exclusion
	}{
		{"open tree", "kustomize/base/crds.yaml", nil},
		{"default-excluded directory", "deploy/examples/crds.yaml", nil},
		{"reviewed exclusion", "reviewed/crds.yaml", []Exclusion{{Path: "reviewed/", Reason: "fixtures", Evidence: "read"}}},
		{"declared copies", "charts/crds/templates/crds.yaml", []Exclusion{{Path: "charts/crds/templates/", Reason: "Helm templates of the listed definitions", Copies: true}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tg := attestingTarget(c.exclude...)
			tg.Paths = []PathSpec{{Path: listed}}
			out := runSynth(t, tg, newSynth(
				release{"v1.0.0", map[string]string{listed: both, c.path: both}},
				release{"v1.1.0", map[string]string{listed: both}},
			))
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			a := pairAttestation(t, out, "1.0.0", "1.1.0")
			if !attestedOf(p, proof, a, len(out.Attestations)) {
				t.Fatalf("a deleted copy is named a loss: pair %s %q, attestation %+v (%d), completeness %+v", p.Status, p.Reason, a, len(out.Attestations), proof.Completeness)
			}
			if !slices.Contains(proof.From.Scan.Copies, c.path) || len(proof.To.Scan.Copies) != 0 {
				t.Fatalf("copies at %s %v, at %s %v", proof.From.Tag, proof.From.Scan.Copies, proof.To.Tag, proof.To.Scan.Copies)
			}
		})
	}
}

// A file outside the listed paths that serves a version the listed definition
// does not serve is a conflict, not a copy, and is compared as before: when
// it is deleted between the releases the pair is not attested, and the reason
// names the definition and the file and release it was carried at. When
// another file keeps the definition and no file serves that version, the
// reason names the lost served version.
func TestAConflictOutsideTheListedPathsIsStillCompared(t *testing.T) {
	const (
		listed = "artifacts/crds.yaml"
		lost   = "reviewed/other/crds.yaml"
		kept   = "reviewed/sub/crds.yaml"
	)
	alpha := crd("Alpha", "v1")
	conflict := crd("Alpha", "v1", "v2")
	// keeps holds the definition beside one the inventory does not hold, so
	// the file is not a copy.
	keeps := alpha + "---\n" + crd("Delta", "v1")
	refused := func(t *testing.T, from, to map[string]string, want []string) {
		t.Helper()
		p, proof, a, attestations := unlistedPair(t, from, to)
		if a.Status == extract.PairAttested || attestations != 0 || proof.Completeness == nil || !slices.Equal(proof.Completeness.Reasons, want) || !proof.From.Scan.Clean() || !proof.To.Scan.Clean() {
			t.Fatalf("pair %s, attestation %+v (%d), completeness %+v, want reasons %v", p.Status, a, attestations, proof.Completeness, want)
		}
	}
	t.Run("deleted", func(t *testing.T) {
		refused(t, map[string]string{listed: alpha, lost: conflict}, map[string]string{listed: alpha},
			[]string{"v1.1.0: " + lost + ", outside the listed paths, no longer carries alphas." + synthGroup + ", which it carried at v1.0.0"})
	})
	t.Run("kept by another file, its version by none", func(t *testing.T) {
		refused(t, map[string]string{listed: alpha, lost: conflict, kept: keeps}, map[string]string{listed: alpha, kept: keeps},
			[]string{"v1.1.0: " + lost + ", outside the listed paths, no longer serves " + synthGroup + "/v2/Alpha of alphas." + synthGroup + ", which no rule of the pair removes"})
	})
}

// The comparison is by definition, not by path. A definition that a file
// outside the listed paths carried at the earlier release and another file
// carries, at another path, at the later one is not lost: the pair is
// attested. The same definition carried by no file at the later release is a
// loss, named once, from the first file in sorted order that carried it and,
// when several files of that release did, with their number; a served version
// that no file serves there is a loss when no rule of the pair removes it.
func TestUnlistedLossIsByDefinitionNotByPath(t *testing.T) {
	const (
		listed = "artifacts/crds.yaml"
		a      = "reviewed/a/crds.yaml"
		z      = "reviewed/z/crds.yaml"
	)
	alpha := crd("Alpha", "v1beta1", "v1")
	beta := crd("Beta", "v1")
	legacy := legacyCRD("Alpha", "v1beta1", "v1")
	for _, c := range []struct {
		name, before, after, body string
	}{
		{"an extra definition under a reviewed exclusion", a, "reviewed/b/crds.yaml", beta},
		{"a v1beta1 copy in the open tree", "config/manifests/crd.yaml", "config/crd/bases/crd.yaml", legacy},
	} {
		t.Run("moved/"+c.name, func(t *testing.T) {
			p, proof, att, attestations := unlistedPair(t,
				map[string]string{listed: alpha, c.before: c.body},
				map[string]string{listed: alpha, c.after: c.body},
			)
			if !attestedOf(p, proof, att, attestations) {
				t.Fatalf("a definition carried at another path is named lost: pair %s %q, attestation %+v (%d), completeness %+v", p.Status, p.Reason, att, attestations, proof.Completeness)
			}
			if findingOf(proof.From.Scan, c.before) == nil || findingOf(proof.To.Scan, c.after) == nil {
				t.Fatalf("the file is not recorded at both releases: %+v %+v", proof.From.Scan.Findings, proof.To.Scan.Findings)
			}
		})
	}
	for _, c := range []struct {
		name     string
		from, to map[string]string
		want     []string
	}{
		{"carried by no file at the later release",
			map[string]string{listed: alpha, a: beta},
			map[string]string{listed: alpha},
			[]string{"v1.1.0: " + a + ", outside the listed paths, no longer carries betas." + synthGroup + ", which it carried at v1.0.0"}},
		{"carried by two files, named once from the first, with their number",
			map[string]string{listed: alpha, a: beta, z: beta},
			map[string]string{listed: alpha},
			[]string{"v1.1.0: " + a + ", outside the listed paths, no longer carries betas." + synthGroup + ", which 2 files carried at v1.0.0, the first of them being " + a}},
		{"a served version no file serves any more",
			map[string]string{listed: alpha, a: crd("Beta", "v1beta1", "v1")},
			map[string]string{listed: alpha, a: beta},
			[]string{"v1.1.0: " + a + ", outside the listed paths, no longer serves " + synthGroup + "/v1beta1/Beta of betas." + synthGroup + ", which no rule of the pair removes"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, proof, att, attestations := unlistedPair(t, c.from, c.to)
			if att.Status == extract.PairAttested || attestations != 0 || proof.Completeness == nil || !slices.Equal(proof.Completeness.Reasons, c.want) || !proof.From.Scan.Clean() || !proof.To.Scan.Clean() {
				t.Fatalf("pair %s, attestation %+v (%d), completeness %+v, want reasons %v", p.Status, att, attestations, proof.Completeness, c.want)
			}
		})
	}
}

// openCarriers reads a path as an open-tree carrier only when no finding of
// the path states a location: the first location stated stands, whatever the
// order of the findings, so a file under a default-excluded directory or a
// reviewed exclusion never stands for one of the open tree. A file has one
// finding of its own, so two findings at a path are not built through the
// extractor's inputs here; the helper is asked directly.
func TestOpenCarriersKeepFirstLocation(t *testing.T) {
	const p = "examples/x/crds.yaml"
	located := Finding{Path: p, Class: ClassExcluded, Location: "default: examples"}
	open := Finding{Path: p, Class: ClassUnattributed}
	for _, tc := range []struct {
		name     string
		findings []Finding
		isOpen   bool
	}{
		{"a located finding, then one of the open tree", []Finding{located, open}, false},
		{"one of the open tree, then a located finding", []Finding{open, located}, false},
		{"one of the open tree alone", []Finding{open}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &tagState{scan: &ScanRecord{Findings: tc.findings, carried: map[string][]CRD{p: {{Name: "kites." + otherGroup}}}}}
			unattributed, every := openCarriers(st)
			if _, ok := every[p]; ok != tc.isOpen {
				t.Fatalf("an open-tree carrier: %v, want %v (%v)", ok, tc.isOpen, tc.findings)
			}
			if _, ok := unattributed[p]; ok != tc.isOpen {
				t.Fatalf("an unattributed open-tree carrier: %v, want %v (%v)", ok, tc.isOpen, tc.findings)
			}
		})
	}
}
