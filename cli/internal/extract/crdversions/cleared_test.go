// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"
)

// carries is the tail of the reason a beta is lost on a path that is not
// listed: what the path no longer carries at the later release, and what it
// carried at the earlier one.
const carries = ", outside the listed paths, no longer carries betas." + synthGroup + ", which it carried at v1.0.0"

// A definition that only a file under a tree the proof cleared at a release
// carried was never an install surface: what the file carried is not asked of
// the later releases, and the pair is attested. The same loss in a file
// outside every default directory, or under a tree the proof refuses, keeps
// the pair from being attested with the reason it always had.
func TestClearedTreeIsNotAnUnlistedLoss(t *testing.T) {
	const (
		root = "pkg/x/testdata"
		kept = root + "/keep.yaml"
		lost = root + "/gone.yaml"
	)
	run := func(t *testing.T, from, to map[string]string) PairProof {
		t.Helper()
		_, proof, _ := treeRun{tg: treeTarget(true), derive: true}.run(t, from, to)
		return proof
	}
	// verdicts are the tree's at the later and at the earlier release.
	verdicts := func(proof PairProof) (*TreeVerdict, *TreeVerdict) {
		return verdictOf(proof, root), verdictOf(PairProof{To: proof.From}, root)
	}
	// The tree is proven at both releases (keep.yaml keeps it nominated);
	// gone.yaml carries Beta at the earlier release and no longer does.
	for _, tc := range []struct {
		name, earlier, later string
	}{
		{"file deleted", crd("Beta", "v1"), ""},
		{"definition removed from the file", crd("Beta", "v1") + "---\n" + crd("Gamma", "v1"), crd("Gamma", "v1")},
		{"served version removed", crd("Beta", "v1beta1", "v1"), crd("Beta", "v1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			from, to := both(map[string]string{kept: crd("Gamma", "v1")})
			from[lost] = tc.earlier
			if tc.later != "" {
				to[lost] = tc.later
			}
			proof := run(t, from, to)
			if !attestable(proof) || !proof.From.Scan.Clean() || !proof.To.Scan.Clean() {
				t.Fatalf("not attested: %+v", proof.Completeness)
			}
			later, earlier := verdicts(proof)
			for _, v := range []*TreeVerdict{later, earlier} {
				if v == nil || v.Verdict != TreeCleared || v.Reason != TreeReasonProven {
					t.Fatalf("verdict %+v", v)
				}
			}
		})
	}

	// loss is the first case above, with more files at both releases.
	loss := func(extra map[string]string) (map[string]string, map[string]string) {
		from, to := both(map[string]string{kept: crd("Gamma", "v1")})
		from[lost] = crd("Beta", "v1")
		for p, c := range extra {
			from[p], to[p] = c, c
		}
		return from, to
	}
	refused := func(t *testing.T, proof PairProof, path string) {
		t.Helper()
		if attestable(proof) || proof.Completeness == nil || !strings.Contains(strings.Join(proof.Completeness.Reasons, "\n"), "v1.1.0: "+path+carries) {
			t.Fatalf("attested, or without the loss of %s: %+v", path, proof.Completeness)
		}
	}
	// A kustomization lists the tree: the proof leaves it unknown at both
	// releases, and the definition is compared as before.
	t.Run("tree the proof refuses", func(t *testing.T) {
		from, to := loss(map[string]string{"deploy/kustomization.yaml": "resources:\n- ../" + kept + "\n"})
		proof := run(t, from, to)
		refused(t, proof, lost)
		later, earlier := verdicts(proof)
		for _, v := range []*TreeVerdict{later, earlier} {
			if v == nil || v.Verdict != TreeUnknown || v.Reason != TreeReasonSurfaceReference {
				t.Fatalf("verdict %+v", v)
			}
		}
	})
	// No default directory names a tree: the file is compared as before.
	t.Run("file outside every default directory", func(t *testing.T) {
		const open = "pkg/x/other/gone.yaml"
		from, to := loss(nil)
		from[open] = from[lost]
		delete(from, lost)
		refused(t, run(t, from, to), open)
	})
}

// A file of a cleared tree that is not read as definitions is not compared
// byte for byte either: the tree is proven not installed at every tag, so
// its bytes say nothing about the upgrade. The same change under a reviewed
// exclusion outside every tree is still refused.
func TestClearedTreeIsNotComparedByteForByte(t *testing.T) {
	const (
		root    = "pkg/x/testdata"
		earlier = "resources:\n- https://example.com/r/x?ref=v1\n"
		later   = "resources:\n- https://example.com/r/y?ref=v2\n"
	)
	// changed runs a pair whose only difference is the kustomization at path:
	// a remote source of another repository, different at the two releases.
	changed := func(t *testing.T, tg Target, path string) PairProof {
		t.Helper()
		from := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), path: earlier}
		to := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1"), path: later}
		_, proof, _ := treeRun{tg: tg, derive: true}.run(t, from, to)
		return proof
	}
	t.Run("cleared tree", func(t *testing.T) {
		proof := changed(t, treeTarget(true), root+"/kustomization.yaml")
		if !attestable(proof) || !proof.From.Scan.Clean() || !proof.To.Scan.Clean() {
			t.Fatalf("not attested: %+v", proof.Completeness)
		}
		if v := verdictOf(proof, root); v == nil || v.Verdict != TreeCleared {
			t.Fatalf("verdict %+v", v)
		}
	})
	t.Run("reviewed exclusion outside every tree", func(t *testing.T) {
		tg := treeTarget(true)
		tg.Exclude = []Exclusion{{Path: "pkg/fixtures/", Reason: "r", Evidence: "e"}}
		proof := changed(t, tg, "pkg/fixtures/kustomization.yaml")
		if attestable(proof) || proof.Completeness == nil || !strings.Contains(strings.Join(proof.Completeness.Reasons, "\n"), "v1.1.0: pkg/fixtures/kustomization.yaml, excluded with content that is not read as definitions, is not as it was at v1.0.0") {
			t.Fatalf("attested, or without the sealed loss: %+v", proof.Completeness)
		}
	})
}

// A file of a cleared tree that holds, beside the definition read from it, a
// definition in a string (the shape hidden_forms_test.go builds) is neither
// nested nor sealed: the rewrite of its finding makes it a derived
// exclusion, which sealExcluded takes out of nested without sealing, so the
// pair stays attested. The same file outside every tree refuses the pair.
func TestClearedTreeNestedFileIsNeitherNestedNorSealed(t *testing.T) {
	const (
		root  = "pkg/x/testdata"
		mixed = root + "/mixed.yaml"
	)
	file := crd("Beta", "v1") + "---\n" + configMapWith(hiddenForms[0].text)
	from, to := both(map[string]string{mixed: file})
	_, proof, _ := treeRun{tg: treeTarget(true), derive: true}.run(t, from, to)
	if !attestable(proof) || !proof.From.Scan.Clean() || !proof.To.Scan.Clean() {
		t.Fatalf("not attested: %+v", proof.Completeness)
	}
	for _, inv := range []*Inventory{proof.To, proof.From} {
		if v := verdictOf(PairProof{To: inv}, root); v == nil || v.Verdict != TreeCleared || v.Reason != TreeReasonProven {
			t.Fatalf("verdict at %s: %+v", inv.Tag, v)
		}
		if sc := inv.Scan; sc != nil {
			for _, p := range sc.nested {
				if p == mixed {
					t.Fatalf("%s is nested at %s", mixed, inv.Tag)
				}
			}
			if _, sealed := sc.sealed[mixed]; sealed {
				t.Fatalf("%s is sealed at %s", mixed, inv.Tag)
			}
		}
	}
}

// A cleared tree does not silence the comparison: when the same definition
// is carried at the earlier release by an open file (outside every
// default-excluded directory and every reviewed exclusion) and by a file of
// the cleared tree, and the open file no longer carries it at the later one
// while the file of the tree is gone, the loss named is the one on the open
// path.
func TestClearedTreeDoesNotMaskAnOpenPathLoss(t *testing.T) {
	const (
		root     = "pkg/x/testdata"
		kept     = root + "/keep.yaml"
		treeLost = root + "/gone.yaml"
		open     = "pkg/x/other/gone.yaml"
	)
	from, to := both(map[string]string{kept: crd("Gamma", "v1")})
	from[treeLost] = crd("Beta", "v1")
	from[open] = crd("Beta", "v1")
	_, proof, _ := treeRun{tg: treeTarget(true), derive: true}.run(t, from, to)
	if attestable(proof) || proof.Completeness == nil || !strings.Contains(strings.Join(proof.Completeness.Reasons, "\n"), "v1.1.0: "+open+carries) {
		t.Fatalf("attested, or without the loss of %s: %+v", open, proof.Completeness)
	}
	for _, inv := range []*Inventory{proof.To, proof.From} {
		if v := verdictOf(PairProof{To: inv}, root); v == nil || v.Verdict != TreeCleared || v.Reason != TreeReasonProven {
			t.Fatalf("verdict at %s: %+v", inv.Tag, v)
		}
	}
}

// A reviewed exclusion whose directory lies under the root of a nominated
// tree is an owned path, so the proof refuses the tree (the verdict unknown,
// the reason install-path) and the file of the exclusion keeps its seal: the
// rewrite of the findings in clearTrees touches only the blocking findings
// of a default directory, and sealExcluded seals every excluded finding
// whose location is not derived, so other bytes at the later release still
// refuse the pair.
func TestReviewedExclusionUnderATreeRootKeepsTheTreeRefusedAndItsFileSealed(t *testing.T) {
	const (
		root    = "pkg/x/testdata"
		kept    = root + "/keep.yaml"
		vault   = root + "/vault/kustomization.yaml"
		earlier = "resources:\n- https://example.com/r/x?ref=v1\n"
		later   = "resources:\n- https://example.com/r/y?ref=v2\n"
	)
	tg := treeTarget(true)
	tg.Exclude = []Exclusion{{Path: root + "/vault/", Reason: "r", Evidence: "e"}}
	from, to := both(map[string]string{kept: crd("Gamma", "v1"), vault: earlier})
	to[vault] = later
	_, proof, _ := treeRun{tg: tg, derive: true}.run(t, from, to)
	if attestable(proof) || proof.Completeness == nil || !strings.Contains(strings.Join(proof.Completeness.Reasons, "\n"), "v1.1.0: "+vault+", excluded with content that is not read as definitions, is not as it was at v1.0.0") {
		t.Fatalf("attested, or without the sealed loss: %+v", proof.Completeness)
	}
	for _, inv := range []*Inventory{proof.To, proof.From} {
		if v := verdictOf(PairProof{To: inv}, root); v == nil || v.Verdict != TreeUnknown || v.Reason != TreeReasonInstallPath {
			t.Fatalf("verdict at %s: %+v", inv.Tag, v)
		}
	}
}
