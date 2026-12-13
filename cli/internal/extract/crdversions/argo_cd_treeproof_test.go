// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// TestArgoCDTreeProofFixture runs the argo-cd target with derived trees over a
// subset fixture of v3.5.0 and v3.6.0 carrying only the listed CRD files,
// manifests/crds/kustomization.yaml, the nine external files under
// default-excluded directories and the install-named symbolic link under
// test/ (no Makefile, script, document or build file). It proves the tree
// proof on that subset; attestation of the real project is shown by a run on
// its mirror.
func TestArgoCDTreeProofFixture(t *testing.T) {
	const (
		argoCDFixtureRoot = "testdata/argo-cd"
		v360Commit        = "f55566445ee3a2a4f3339bf10df0f6bc1ecf7f23"
		linkDir           = "test/e2e/testdata2/guestbook-symlink-files"
		linkPath          = linkDir + "/kustomization.yaml"
	)

	tg := target(t, "argo-cd")
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	src := extract.FixtureReader{Root: argoCDFixtureRoot}

	// Confirm the fixture actually serves the symbolic link as mode 120000.
	entries, err := src.List(repo, v360Commit, linkDir)
	must(t, err)
	if len(entries) != 1 || entries[0].Path != linkPath || entries[0].Mode != "120000" || entries[0].Type != "blob" {
		t.Fatalf("fixture link entries %+v, want mode 120000 blob at %s", entries, linkPath)
	}

	x := New(tg).WithDerivedTrees()
	out, err := extract.Run(context.Background(), x, ReleaseTags(x, src), src, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	if len(out.Manifest.Pairs) != 1 || out.Manifest.Totals.Derived != 1 || out.Manifest.Totals.Withheld != 0 || out.Manifest.Totals.Rules != 0 {
		t.Fatalf("totals %+v", out.Manifest.Totals)
	}
	p, proof := pairOf(t, out, "3.5.0", "3.6.0")
	if p.Status != extract.PairDerived {
		t.Fatalf("pair status %+v", p)
	}
	if !proof.Completeness.Attestable || len(proof.Completeness.Reasons) != 0 {
		t.Fatalf("argo-cd fixture subset 3.5 -> 3.6 must be attestable: %+v", proof.Completeness)
	}
	if p.Attestation == nil || p.Attestation.Status != extract.PairAttested {
		t.Fatalf("argo-cd fixture subset 3.6 attestation %+v", p.Attestation)
	}
	if len(out.Attestations) != 1 || out.Attestations[0].Line != "3.6" || out.Attestations[0].Component != "pkg:github/argoproj/argo-cd" {
		t.Fatalf("attestations %+v", out.Attestations)
	}

	wantRoots := []struct {
		root  string
		class string
		files []string
	}{
		{
			root:  "examples",
			class: TreeClassExample,
			files: []string{"examples/known-hosts/kustomization.yaml"},
		},
		{
			root:  "reposerver/repository/testdata",
			class: TreeClassTest,
			files: []string{"reposerver/repository/testdata/helm-with-dependencies/Chart.yaml"},
		},
		{
			root:  "test",
			class: TreeClassTest,
			files: []string{
				"test/e2e/testdata/helm-oci-authed-with-dependencies/Chart.yaml",
				"test/e2e/testdata/helm-oci-with-dependencies/Chart.yaml",
				"test/e2e/testdata/helm-with-dependencies/Chart.yaml",
				"test/e2e/testdata/helm-with-multiple-dependencies-permission-denied/Chart.yaml",
				"test/e2e/testdata/helm-with-multiple-dependencies/Chart.yaml",
			},
		},
		{
			root:  "util/helm/testdata",
			class: TreeClassTest,
			files: []string{"util/helm/testdata/dependency/Chart.yaml"},
		},
	}

	for _, rel := range []struct {
		name string
		scan *ScanRecord
	}{
		{"v3.5.0", proof.From.Scan},
		{"v3.6.0", proof.To.Scan},
	} {
		if rel.scan == nil || !rel.scan.Clean() {
			t.Fatalf("%s scan not clean: %+v", rel.name, rel.scan)
		}
		if len(rel.scan.TreeVerdicts) != len(wantRoots) {
			t.Fatalf("%s tree verdicts count = %d, want %d: %+v", rel.name, len(rel.scan.TreeVerdicts), len(wantRoots), rel.scan.TreeVerdicts)
		}
		for i, want := range wantRoots {
			v := rel.scan.TreeVerdicts[i]
			if v.Root != want.root || v.Verdict != TreeCleared || v.Class != want.class || v.Reason != TreeReasonProven {
				t.Fatalf("%s verdict[%d] = %+v, want cleared %s (%s)", rel.name, i, v, want.root, want.class)
			}
			var gotPaths []string
			classes := treeFileClasses(t, &v)
			for _, f := range v.Files {
				gotPaths = append(gotPaths, f.Path)
				if f.OID == "" || f.SHA256 == "" || f.Class != ClassExternal {
					t.Fatalf("%s verdict %s file %+v, want class %q with digests", rel.name, v.Root, f, ClassExternal)
				}
				if classes[f.Path] != ClassExternal {
					t.Fatalf("%s verdict %s file %s class = %q, want %q", rel.name, v.Root, f.Path, classes[f.Path], ClassExternal)
				}
				fd := findingOf(rel.scan, f.Path)
				wantLoc := derivedPrefix + want.class + " " + want.root + "/"
				if fd == nil || fd.Class != ClassExcluded || fd.Reason != ReasonExternalSource || fd.Location != wantLoc {
					t.Fatalf("%s finding for %s = %+v, want excluded/external-source at %q", rel.name, f.Path, fd, wantLoc)
				}
			}
			slices.Sort(gotPaths)
			if !slices.Equal(gotPaths, want.files) {
				t.Fatalf("%s verdict %s files = %v, want %v", rel.name, v.Root, gotPaths, want.files)
			}
		}
	}
}
