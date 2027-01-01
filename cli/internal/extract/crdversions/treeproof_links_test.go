// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// unreadableLink marks a link whose target text cannot be read.
const unreadableLink = "\x00unreadable"

// targetLinkRepo marks the listed paths as symbolic links (mode 120000) and
// serves each link's target text as the blob content, as the tree does.
type targetLinkRepo struct {
	synthRepo
	links map[string]string
}

func (l targetLinkRepo) List(r extract.RepoRef, c, d string) ([]extract.TreeEntry, error) {
	es, err := l.synthRepo.List(r, c, d)
	for i := range es {
		if _, ok := l.links[es[i].Path]; ok {
			es[i].Mode = "120000"
		}
	}
	return es, err
}

func (l targetLinkRepo) Read(r extract.RepoRef, c, p string) ([]byte, error) {
	if t, ok := l.links[p]; ok {
		if t == unreadableLink {
			return nil, os.ErrInvalid
		}
		return []byte(t), nil
	}
	return l.synthRepo.Read(r, c, p)
}

// runLinks runs the derived-tree scan with links that carry target text.
func runLinks(t *testing.T, extra map[string]string, links map[string]string) PairProof {
	t.Helper()
	from, to := both(extra)
	s := newSynth(release{"v1.0.0", from}, release{"v1.1.0", to})
	tg := treeTarget(true)
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup)).WithDerivedTrees()
	out, err := extract.Run(context.Background(), x, ReleaseTags(x, s), targetLinkRepo{s, links}, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	_, proof := pairOf(t, out, "1.0.0", "1.1.0")
	return proof
}

// A link is followed to its target. The fixture root is "test" with one
// fixture CRD; every case adds links and their target files.
func TestTreeProofLinkTargets(t *testing.T) {
	fix := func(root string, extra map[string]string) map[string]string {
		m := map[string]string{root + "/data/" + fixtureCRD: crd("Gamma", "v1")}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	cases := []struct {
		name  string
		extra map[string]string
		links map[string]string
		// blocks: the fixture root stays unknown because of a link.
		blocks bool
		// root is the fixture root ("test" when empty); reason is the
		// expected reason of an unknown verdict (symbolic-link when empty).
		root   string
		reason string
	}{
		// Cleared: the link and its resolved target lie in the same root.
		{
			name:  "file link to a sibling folder inside the root",
			extra: map[string]string{"test/e2e/testdata2/guestbook-symlink-files/kustomization.yaml": "x", "test/e2e/testdata2/guestbook/kustomization.yaml": "x"},
			links: map[string]string{"test/e2e/testdata2/guestbook-symlink-files/kustomization.yaml": "../guestbook/kustomization.yaml"},
		},
		{
			name:  "folder link inside the root",
			extra: map[string]string{"test/e2e/testdata2/guestbook-symlink-folder": "x", "test/e2e/testdata2/guestbook/app.yaml": "x"},
			links: map[string]string{"test/e2e/testdata2/guestbook-symlink-folder": "guestbook"},
		},
		{
			name:  "file link to a neighbour file inside the root",
			extra: map[string]string{"test/data/in-bounds-values-file-link/values.yaml": "x", "test/data/in-bounds-values-file-link/values-2.yaml": "x"},
			links: map[string]string{"test/data/in-bounds-values-file-link/values.yaml": "values-2.yaml"},
		},
		{
			name:  "shared step template two folders up inside the root",
			extra: map[string]string{"test/conformance/chainsaw/gen/_step-templates/create-policy.yaml": "x", "test/conformance/chainsaw/_step-templates/create-policy.yaml": "x"},
			links: map[string]string{"test/conformance/chainsaw/gen/_step-templates/create-policy.yaml": "../../_step-templates/create-policy.yaml"},
		},
		{
			name:  "target with dot-dot that stays inside the repository and the root",
			extra: map[string]string{"test/a/b/link.yaml": "x", "test/a/c/real.yaml": "x"},
			links: map[string]string{"test/a/b/link.yaml": "../../a/./c/../c/real.yaml"},
		},
		// Cleared: the link lies outside the root and points to no root.
		{
			name:  "install-like folder link whose target lies in no root",
			extra: map[string]string{"deploy/helm/grafana-operator/charts/crds/crds": "x", "deploy/helm/grafana-operator/files/crds/a.yaml": "x"},
			links: map[string]string{"deploy/helm/grafana-operator/charts/crds/crds": "../../files/crds"},
		},
		{
			name:  "link named like a kustomization whose target is another kustomization",
			extra: map[string]string{"deploy/kustomization.yaml": "x", "other/kustomization.yaml": "resources:\n- a.yaml\n"},
			links: map[string]string{"deploy/kustomization.yaml": "../other/kustomization.yaml"},
		},
		{
			name:  "link named like a chart file whose target lies in no root",
			extra: map[string]string{"charts/x/Chart.yaml": "x", "charts/shared/Chart.yaml": "x"},
			links: map[string]string{"charts/x/Chart.yaml": "../shared/Chart.yaml"},
		},
		{
			name:  "outside link with dot-dot that stays inside the repository",
			extra: map[string]string{"other/a/link.yaml": "x", "other/b/c.yaml": "x"},
			links: map[string]string{"other/a/link.yaml": "../b/c.yaml"},
		},
		// Blocked: the link reaches into the root from outside.
		{
			name:   "install surface link into the root",
			extra:  map[string]string{"deploy/chart/templates/x.yaml": "x"},
			links:  map[string]string{"deploy/chart/templates/x.yaml": "../../../test/data/crd.yaml"},
			blocks: true,
		},
		{
			name:   "kustomization link into the root",
			extra:  map[string]string{"deploy/kustomization.yaml": "x"},
			links:  map[string]string{"deploy/kustomization.yaml": "../test/data/crd.yaml"},
			blocks: true,
		},
		{
			name:   "outside folder link into the root",
			extra:  map[string]string{"deploy/shared": "x"},
			links:  map[string]string{"deploy/shared": "../test/data"},
			blocks: true,
		},
		// Blocked: unresolvable, absolute or leaving the repository (every root).
		{
			name:   "absolute target outside the root",
			extra:  map[string]string{"other/link.yaml": "x"},
			links:  map[string]string{"other/link.yaml": "/etc/hosts"},
			blocks: true,
		},
		{
			name:   "absolute target inside the root link",
			extra:  map[string]string{"test/data/link.yaml": "x"},
			links:  map[string]string{"test/data/link.yaml": "/test/data/crd.yaml"},
			blocks: true,
		},
		{
			name:   "target leaves the repository by dot-dot, link outside the root",
			extra:  map[string]string{"other/link.yaml": "x"},
			links:  map[string]string{"other/link.yaml": "../../../etc/hosts"},
			blocks: true,
		},
		{
			name:   "target leaves the repository by dot-dot, link inside the root",
			extra:  map[string]string{"test/data/link.yaml": "x"},
			links:  map[string]string{"test/data/link.yaml": "../../../../etc/hosts"},
			blocks: true,
		},
		{
			name:   "target text cannot be read, link outside the root",
			extra:  map[string]string{"other/link.yaml": "x"},
			links:  map[string]string{"other/link.yaml": unreadableLink},
			blocks: true,
		},
		{
			name:   "empty target text",
			extra:  map[string]string{"other/link.yaml": "x"},
			links:  map[string]string{"other/link.yaml": ""},
			blocks: true,
		},
		{
			name:   "target text cannot be read, link inside the root",
			extra:  map[string]string{"test/data/link.yaml": "x"},
			links:  map[string]string{"test/data/link.yaml": unreadableLink},
			blocks: true,
		},
		// Blocked (fail closed, outside this ticket): inside the root, target outside it.
		{
			name:   "link inside the root to a file outside it, inside the repository",
			extra:  map[string]string{"test/data/link.yaml": "x", "docs/readme.md": "x"},
			links:  map[string]string{"test/data/link.yaml": "../../docs/readme.md"},
			blocks: true,
		},
		// Blocked: a link named like an install file, read by its tool from a
		// target the guard does not read by name.
		{
			name:   "link named like a kustomization to a file that references the tree",
			extra:  map[string]string{"deploy/kustomization.yaml": "x", "other/base.yaml": "resources:\n- ../test/data\n"},
			links:  map[string]string{"deploy/kustomization.yaml": "../other/base.yaml"},
			blocks: true,
		},
		{
			name:   "link named like a Makefile to a file of another name",
			extra:  map[string]string{"deploy/Makefile": "x", "other/recipes.yaml": "x"},
			links:  map[string]string{"deploy/Makefile": "../other/recipes.yaml"},
			blocks: true,
		},
		{
			name:   "link named like a kustomization to another link",
			extra:  map[string]string{"deploy/kustomization.yaml": "x", "other/kustomization.yaml": "x"},
			links:  map[string]string{"deploy/kustomization.yaml": "../other/kustomization.yaml", "other/kustomization.yaml": "base.yaml"},
			blocks: true,
		},
		// Blocked: a target read through a link component.
		{
			name:   "dot-dot after a link component lands inside the root",
			root:   "x/test",
			extra:  map[string]string{"x/test/D": "x", "x/test/sub/deep/f.yaml": "x", "x/q": "x", "deploy/l": "x"},
			links:  map[string]string{"x/test/D": "sub/deep", "deploy/l": "../x/test/D/../../q"},
			blocks: true,
		},
		// Blocked: a link from outside to an ancestor of the root.
		{
			name:   "outside link to an ancestor of the root",
			root:   "x/test",
			extra:  map[string]string{"a/l": "x", "x/other.yaml": "x"},
			links:  map[string]string{"a/l": "../x"},
			blocks: true,
		},
		// Blocked: a path that differs only in case.
		{
			name:   "target that differs from the root in case",
			extra:  map[string]string{"deploy/l": "x"},
			links:  map[string]string{"deploy/l": "../TEST/data"},
			blocks: true,
		},
		{
			name:   "link inside the root to a target outside it that differs in case from a listed name",
			extra:  map[string]string{"test/data/l": "x", "docs/r.md": "x"},
			links:  map[string]string{"test/data/l": "../../DOCS/r.md"},
			blocks: true,
		},
		// Blocked: further shapes.
		{
			name:   "target equal to the root",
			extra:  map[string]string{"deploy/l": "x"},
			links:  map[string]string{"deploy/l": "../test"},
			blocks: true,
		},
		{
			name:   "link inside the root to another fixture root",
			extra:  map[string]string{"test/data/l": "x", "examples/data/crd.yaml": "x"},
			links:  map[string]string{"test/data/l": "../../examples/data/crd.yaml"},
			blocks: true,
		},
		{
			name:   "link at the repository root into the root",
			extra:  map[string]string{"link.yaml": "x"},
			links:  map[string]string{"link.yaml": "test/data/crd.yaml"},
			blocks: true,
		},
		{
			name:   "outside folder link to the repository root",
			extra:  map[string]string{"deploy/up": "x"},
			links:  map[string]string{"deploy/up": ".."},
			blocks: true,
		},
		{
			name:   "outside chain: the inner link reaches into the root",
			extra:  map[string]string{"deploy/a": "x", "deploy/b": "x"},
			links:  map[string]string{"deploy/a": "b", "deploy/b": "../test/data"},
			blocks: true,
		},
		{
			name:   "more links than the bound",
			extra:  manyLinks(maxTreeSymlinks + 1),
			links:  manyLinkTargets(maxTreeSymlinks + 1),
			blocks: true,
			reason: TreeReasonBounds,
		},
		// Cleared: further shapes.
		{
			name:  "chain inside the root",
			extra: map[string]string{"test/data/a": "x", "test/data/b": "x", "test/data/c.yaml": "x"},
			links: map[string]string{"test/data/a": "b", "test/data/b": "c.yaml"},
		},
		{
			name:  "link at the repository root to a file in no root",
			extra: map[string]string{"link.yaml": "x", "other/c.yaml": "x"},
			links: map[string]string{"link.yaml": "other/c.yaml"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := tc.root
			if root == "" {
				root = "test"
			}
			reason := tc.reason
			if reason == "" {
				reason = TreeReasonSymlink
			}
			proof := runLinks(t, fix(root, tc.extra), tc.links)
			v := verdictOf(proof, root)
			if tc.blocks {
				if attestable(proof) || (proof.To != nil && proof.To.Scan.Clean()) {
					t.Fatalf("the tree was cleared")
				}
				if v == nil || v.Verdict != TreeUnknown || v.Reason != reason {
					t.Fatalf("verdict %+v, want unknown by %s", v, reason)
				}
				return
			}
			if v == nil || v.Verdict != TreeCleared || !attestable(proof) || !proof.To.Scan.Clean() {
				t.Fatalf("not cleared: verdict %+v", v)
			}
		})
	}
}

// manyLinks and manyLinkTargets make n links outside the fixture root, one
// more than the bound of the scan.
func manyLinks(n int) map[string]string {
	m := map[string]string{}
	for i := 0; i < n; i++ {
		m[fmt.Sprintf("many/l%d.yaml", i)] = "x"
	}
	return m
}

func manyLinkTargets(n int) map[string]string {
	m := map[string]string{}
	for i := 0; i < n; i++ {
		m[fmt.Sprintf("many/l%d.yaml", i)] = "../other/t.yaml"
	}
	return m
}
