// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// strictUnreadable marks a link whose target text cannot be read.
const strictUnreadable = "\x00unreadable"

// strictLinkRepo marks the listed paths as symbolic links (mode 120000) and
// serves each link's target text as the blob content, as the tree does.
type strictLinkRepo struct {
	synthRepo
	links map[string]string
}

func (l strictLinkRepo) List(r extract.RepoRef, c, d string) ([]extract.TreeEntry, error) {
	es, err := l.synthRepo.List(r, c, d)
	for i := range es {
		if _, ok := l.links[es[i].Path]; ok {
			es[i].Mode = "120000"
		}
	}
	return es, err
}

func (l strictLinkRepo) Read(r extract.RepoRef, c, p string) ([]byte, error) {
	if t, ok := l.links[p]; ok {
		if t == strictUnreadable {
			return nil, os.ErrInvalid
		}
		return []byte(t), nil
	}
	return l.synthRepo.Read(r, c, p)
}

// runStrictLinks runs the derived-tree scan with links that carry target text.
func runStrictLinks(t *testing.T, extra map[string]string, links map[string]string) PairProof {
	t.Helper()
	from, to := both(extra)
	s := newSynth(release{"v1.0.0", from}, release{"v1.1.0", to})
	tg := treeTarget(true)
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup)).WithDerivedTrees()
	out, err := extract.Run(context.Background(), x, ReleaseTags(x, s), strictLinkRepo{s, links}, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	_, proof := pairOf(t, out, "1.0.0", "1.1.0")
	return proof
}

// wantBlocked fails unless the root stays unknown for the given reason.
func wantBlocked(t *testing.T, proof PairProof, root, reason string) {
	t.Helper()
	if attestable(proof) || (proof.To != nil && proof.To.Scan.Clean()) {
		t.Fatalf("the tree %s was cleared", root)
	}
	v := verdictOf(proof, root)
	if v == nil || v.Verdict != TreeUnknown || v.Reason != reason {
		t.Fatalf("verdict of %s is %+v, want unknown by %s", root, v, reason)
	}
}

// A link that is not covered by the name rule and lies outside a fixture
// root blocks that root when its target lies in it; a link that cannot be
// placed blocks every root. Links are never followed.
func TestTreeProofLinkStrict(t *testing.T) {
	cases := []struct {
		name  string
		root  string
		extra map[string]string
		links map[string]string
	}{
		{
			name:  "outside link into the root",
			extra: map[string]string{"deploy/chart/templates/x.yaml": "x"},
			links: map[string]string{"deploy/chart/templates/x.yaml": "../../../test/data/crd.yaml"},
		},
		{
			name:  "outside link to a plain file in the root",
			extra: map[string]string{"other/deep/l.txt": "x"},
			links: map[string]string{"other/deep/l.txt": "../../test/data/crd.yaml"},
		},
		{
			name:  "outside folder link into the root",
			extra: map[string]string{"other/folder": "x"},
			links: map[string]string{"other/folder": "../test/data"},
		},
		{
			name:  "outside link to the root itself",
			extra: map[string]string{"other/folder": "x"},
			links: map[string]string{"other/folder": "../test"},
		},
		{
			name:  "outside link to an ancestor of the root",
			root:  "pkg/test",
			extra: map[string]string{"pkg/test/data/crd.yaml": crd("Gamma", "v1"), "other/folder": "x"},
			links: map[string]string{"other/folder": "../pkg"},
		},
		{
			name:  "absolute target, link outside the root",
			extra: map[string]string{"other/link.yaml": "x"},
			links: map[string]string{"other/link.yaml": "/etc/hosts"},
		},
		{
			name:  "absolute target, link inside the root",
			extra: map[string]string{"test/data/link.yaml": "x"},
			links: map[string]string{"test/data/link.yaml": "/test/data/crd.yaml"},
		},
		{
			name:  "target leaves the repository, link outside the root",
			extra: map[string]string{"other/link.yaml": "x"},
			links: map[string]string{"other/link.yaml": "../../../etc/hosts"},
		},
		{
			name:  "target leaves the repository, link inside the root",
			extra: map[string]string{"test/data/link.yaml": "x"},
			links: map[string]string{"test/data/link.yaml": "../../../../etc/hosts"},
		},
		{
			name:  "target cannot be read, link outside the root",
			extra: map[string]string{"other/link.yaml": "x"},
			links: map[string]string{"other/link.yaml": strictUnreadable},
		},
		{
			name:  "target cannot be read, link inside the root",
			extra: map[string]string{"test/data/link.yaml": "x"},
			links: map[string]string{"test/data/link.yaml": strictUnreadable},
		},
		{
			name:  "empty target",
			extra: map[string]string{"other/link.yaml": "x"},
			links: map[string]string{"other/link.yaml": ""},
		},
		{
			name:  "link inside the root to a file outside it, inside the repository",
			extra: map[string]string{"test/data/link.yaml": "x", "docs/readme.md": "x"},
			links: map[string]string{"test/data/link.yaml": "../../docs/readme.md"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			extra := map[string]string{"test/data/" + fixtureCRD: crd("Gamma", "v1")}
			for k, v := range tc.extra {
				extra[k] = v
			}
			root := tc.root
			if root == "" {
				root = "test"
			}
			wantBlocked(t, runStrictLinks(t, extra, tc.links), root, TreeReasonSymlink)
		})
	}
}

// More links than the bound leave the tree unknown by the bounds reason.
func TestTreeProofLinkStrictBound(t *testing.T) {
	extra := map[string]string{"test/data/" + fixtureCRD: crd("Gamma", "v1")}
	links := map[string]string{}
	for i := 0; i <= maxTreeSymlinks; i++ {
		p := fmt.Sprintf("other/l%04d", i)
		extra[p] = "x"
		links[p] = "../other/l0000"
	}
	wantBlocked(t, runStrictLinks(t, extra, links), "test", TreeReasonBounds)
}

// A link inside one fixture root that points at another blocks the first as
// before; the second is reached from outside and is blocked too.
func TestTreeProofLinkStrictTwoRoots(t *testing.T) {
	extra := map[string]string{
		"test/data/" + fixtureCRD:     crd("Gamma", "v1"),
		"examples/data/" + fixtureCRD: crd("Delta", "v1"),
		"test/data/link.yaml":         "x",
	}
	links := map[string]string{"test/data/link.yaml": "../../examples/data/crd.yaml"}
	proof := runStrictLinks(t, extra, links)
	wantBlocked(t, proof, "test", TreeReasonSymlink)
	wantBlocked(t, proof, "examples", TreeReasonSymlink)
}
