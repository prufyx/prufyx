// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The fixtures directory of a test tree: third-party definitions a test run
// loads, beside CI that names other parts of the tree.

const (
	fixtureFile  = "tests/fixtures/route.yaml"
	fixtureGroup = "route.vendor.io"
	// ciNamesE2E keeps the whole test tree unknown without naming fixtures.
	ciNamesE2E = "run: make -C tests/e2e all\n"
)

func fixtureTrees(extra map[string]string) (map[string]string, map[string]string) {
	files := map[string]string{
		fixtureFile:                 crdIn(fixtureGroup, "Route", "v1"),
		".github/workflows/ci.yaml": ciNamesE2E,
	}
	for p, c := range extra {
		if c == "" {
			delete(files, p)
			continue
		}
		files[p] = c
	}
	return both(files)
}

func requireBlocked(t *testing.T, proof PairProof) {
	t.Helper()
	if attestable(proof) || proof.To == nil || proof.To.Scan.Clean() {
		t.Fatalf("cleared: %+v", proof.To.Scan.TreeVerdicts)
	}
	for _, f := range proof.To.Scan.Findings {
		if f.Path == fixtureFile && !f.blocks() {
			t.Fatalf("the fixture was rewritten: %+v", f)
		}
	}
}

func TestFixtureDirectoryClears(t *testing.T) {
	for _, tc := range []struct{ path, sub, top, ci string }{
		{fixtureFile, "tests/fixtures", "tests", ciNamesE2E},
		{"test/unit/fixtures/sub/route.yaml", "test/unit/fixtures", "test", "run: make -C test/e2e all\n"},
	} {
		path := tc.path
		t.Run(path, func(t *testing.T) {
			from, to := fixtureTrees(map[string]string{fixtureFile: "", path: crdIn(fixtureGroup, "Route", "v1"), ".github/workflows/ci.yaml": tc.ci})
			_, off, _ := treeRun{tg: treeTarget(true)}.run(t, from, to)
			if attestable(off) || off.To.Scan.Clean() {
				t.Fatal("without the option the fixture must keep blocking")
			}
			_, plain, _ := treeRun{tg: treeTarget(false), derive: true}.run(t, from, to)
			if plain.To.Scan.Clean() || len(plain.To.Scan.TreeVerdicts) != 0 {
				t.Fatal("a target that neither attests nor asks for group rules derives nothing")
			}
			_, on, _ := treeRun{tg: treeTarget(true), derive: true}.run(t, from, to)
			if !attestable(on) || !on.From.Scan.Clean() || !on.To.Scan.Clean() {
				t.Fatalf("not cleared: %+v %+v", on.Completeness, on.To.Scan.TreeVerdicts)
			}
			sub := tc.sub
			v := verdictOf(on, sub)
			if v == nil || v.Verdict != TreeCleared || v.Count != 1 || len(v.Files) != 1 || v.CheckedDigest == "" {
				t.Fatalf("verdict %+v", v)
			}
			if w := verdictOf(on, tc.top); w == nil || w.Verdict != TreeUnknown || w.Reason != TreeReasonUnreadSurface {
				t.Fatalf("the whole tree stays unknown: %+v", w)
			}
			f := findingOf(on.To.Scan, path)
			if f == nil || f.blocks() || f.Location != derivedPrefix+TreeClassTest+" "+sub+"/" || !slices.Equal(f.CRDs, []string{"routes." + fixtureGroup}) {
				t.Fatalf("finding %+v", f)
			}
		})
	}
}

func TestFixtureDirectoryRefused(t *testing.T) {
	cases := map[string]map[string]string{
		"a differing copy of a listed definition": {fixtureFile: crd("Alpha", "v1beta1", "v1")},
		"a definition of the project's group":     {fixtureFile: crd("Gamma", "v1")},
		"a parent of the project's group":         {fixtureFile: crdIn("example.io", "Gamma", "v1")},
		"a child of the project's group":          {fixtureFile: crdIn("sub."+synthGroup, "Gamma", "v1")},
		"one own definition among foreign ones":   {fixtureFile: crdIn(fixtureGroup, "Route", "v1") + "---\n" + crd("Gamma", "v1")},
		"an unread file":                          {"tests/fixtures/bad.yaml": "kind: CustomResourceDefinition\nspec: [\n"},
		"not a fixtures directory":                {fixtureFile: "", "tests/data/route.yaml": crdIn(fixtureGroup, "Route", "v1")},
		"not a test tree":                         {fixtureFile: "", "examples/fixtures/route.yaml": crdIn(fixtureGroup, "Route", "v1"), ".github/workflows/ci.yaml": "run: make -C examples/e2e all\n"},
		"CI names the whole tree":                 {".github/workflows/ci.yaml": "run: kubectl apply -R -f tests/\n"},
		"CI names the fixtures":                   {".github/workflows/ci.yaml": "run: kubectl apply -f tests/fixtures\n"},
		"a test script names them relatively":     {"tests/e2e/run.sh": "cd .. && kubectl apply -f fixtures/route.yaml\n"},
		"a test Makefile installs them":           {"tests/Makefile": "install:\n\tkubectl apply -f fixtures/route.yaml\n"},
		"a tool script names a variable path":     {"hack/apply.py": "os.system('kubectl apply -f $ROOT/fixtures/route.yaml')\n"},
		"Go code opens a fixtures directory":      {"cmd/main.go": "package main\n\nfunc f() { _, _ = os.ReadDir(\"fixtures\") }\n"},
		"a kustomization lists the fixture":       {"deploy/kustomization.yaml": "resources:\n- ../tests/fixtures/route.yaml\n"},
		"an install target applies the fixture":   {"Makefile": "install:\n\tkubectl apply -f tests/fixtures/route.yaml\n"},
		"a container build takes everything":      {"Dockerfile": "FROM scratch\nCOPY . /src\n"},
		"a container build takes the fixtures":    {"Dockerfile": "FROM scratch\nCOPY tests/fixtures /crds\n"},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			from, to := fixtureTrees(extra)
			_, proof, _ := treeRun{tg: treeTarget(true), derive: true}.run(t, from, to)
			requireBlocked(t, proof)
		})
	}
}

// A group the table gives to the project, or to more than one project, is
// not another project's test input.
func TestFixtureDirectoryOwnershipRefused(t *testing.T) {
	tg := treeTarget(true)
	own := syntheticOwnership(tg, synthGroup, fixtureGroup)
	ps := customresources.Projects()
	for _, slug := range []string{"zz1", "zz2"} {
		ps = append(ps, customresources.Project{Slug: slug, Groups: []customresources.Group{{Name: fixtureGroup}}})
	}
	ambiguous := customresources.NewIndex(ps)
	for name, ix := range map[string]customresources.Index{"own": own, "ambiguous": ambiguous} {
		t.Run(name, func(t *testing.T) {
			from, to := fixtureTrees(nil)
			_, proof, _ := treeRun{tg: tg, derive: true, ix: &ix}.run(t, from, to)
			requireBlocked(t, proof)
		})
	}
}

// A cleared fixture is still compared between releases: one that a later
// release drops keeps the pair from attestation.
func TestFixtureDroppedIsStillALoss(t *testing.T) {
	from, to := fixtureTrees(map[string]string{"tests/fixtures/other.yaml": crdIn("other.vendor.io", "Other", "v1")})
	delete(to, "tests/fixtures/other.yaml")
	_, proof, _ := treeRun{tg: treeTarget(true), derive: true}.run(t, from, to)
	if attestable(proof) {
		t.Fatal("a dropped fixture definition is not asked about")
	}
}

// Removed group rules need a clean scan of the later line: a target that asks
// for them runs the same proof, attesting or not.
func TestFixtureDirectoryGroupRules(t *testing.T) {
	later := map[string]string{
		"deploy/crds/new.yaml":      groupCRD(newGroup, "Widget", "v1"),
		fixtureFile:                 crdIn(fixtureGroup, "Route", "v1"),
		".github/workflows/ci.yaml": ciNamesE2E,
	}
	removed := map[string]string{"tests/fixtures/old.yaml": groupCRD(oldGroup, "Gadget", "v1")}
	for name, tc := range map[string]struct {
		derive bool
		extra  map[string]string
		rules  int
	}{
		"cleared":                             {derive: true, rules: 1},
		"not derived":                         {},
		"a fixture keeps the removed group":   {derive: true, extra: removed},
		"CI names the fixtures of the line":   {derive: true, extra: map[string]string{".github/workflows/ci.yaml": "run: kubectl apply -f tests/fixtures\n"}},
		"a fixture defines the removed group": {derive: true, extra: map[string]string{fixtureFile: groupCRD(oldGroup, "Widget", "v1")}},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{}
			for p, c := range later {
				files[p] = c
			}
			for p, c := range tc.extra {
				files[p] = c
			}
			tg := synthTarget()
			tg.RemovedGroupRules, tg.Attest = true, false
			s := newSynth(release{"v1.0.0", map[string]string{"deploy/crds/old.yaml": groupCRD(oldGroup, "Widget", "v1")}}, release{"v2.0.0", files})
			repo, err := extract.ParseRepo(tg.Repo)
			must(t, err)
			e := New(tg).WithIndex(groupOwnership(tg, newGroup, oldGroup))
			if tc.derive {
				e = e.WithDerivedTrees()
			}
			out, err := extract.Run(context.Background(), e, ReleaseTags(e, s), s, extract.Options{Repo: repo, DerivedAt: derivedAt})
			must(t, err)
			if len(out.Entries) != tc.rules {
				t.Fatalf("%d rules, want %d; pairs %+v", len(out.Entries), tc.rules, out.Manifest.Pairs)
			}
		})
	}
}
