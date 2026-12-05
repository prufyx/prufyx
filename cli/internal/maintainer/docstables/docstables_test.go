// SPDX-License-Identifier: AGPL-3.0-only

package docstables

import (
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// Every row of a generated table has as many cells as its header: a value
// holding "|" is escaped, never a cell boundary.
func TestTablesAreWellFormed(t *testing.T) {
	boundary := regexp.MustCompile(`(^|[^\\])\|`)
	for _, f := range Generate() {
		cells := 0
		for _, line := range strings.Split(f.Content, "\n") {
			if !strings.HasPrefix(line, "|") {
				cells = 0
				continue
			}
			n := len(boundary.FindAllString(line, -1))
			if cells == 0 {
				cells = n
			} else if n != cells {
				t.Errorf("%s: %d cell boundaries, header has %d: %s", f.Path, n, cells, line)
			}
		}
	}
}

// A target with a release ceiling says so in its row; one without does not.
func TestReleaseCeilingIsStated(t *testing.T) {
	tg, ok := crdversions.TargetFor("cilium")
	if !ok {
		t.Fatal("no cilium target")
	}
	const words = "(only releases below "
	tg.MaxBefore = [2]int{}
	if got := CRDTargets([]crdversions.Target{tg}); strings.Contains(got, words) {
		t.Errorf("no ceiling, but the table states one:\n%s", got)
	}
	tg.MaxBefore = [2]int{9, 4}
	if got := CRDTargets([]crdversions.Target{tg}); !strings.Contains(got, words+"9.4.0)") {
		t.Errorf("the ceiling is not stated:\n%s", got)
	}
}

// Each target and each project of the data has exactly one row.
func TestOneRowPerEntry(t *testing.T) {
	files := Generate()
	for _, tg := range crdversions.Targets {
		if n := strings.Count(files[0].Content, "\n| `"+tg.ExtractorID()+"` |"); n != 1 {
			t.Errorf("%s: %d rows", tg.ExtractorID(), n)
		}
	}
	for _, p := range customresources.Projects() {
		if n := strings.Count(files[1].Content, "\n| `"+p.Slug+"` | "); n != 1+boolInt(p.Community()) {
			t.Errorf("%s: %d rows", p.Slug, n)
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestCRDTargetsRendersRemoteChannelsAndEscapes(t *testing.T) {
	a := []byte(`{"schema": "prufyx.io/crd-version-target/v1", "target":
  {"project": "a", "name": "A", "repo": "github.com/x/a", "component": "pkg:github/x/a", "factProject": "a", "tagPrefixes": ["v", ""], "minFrom": "1.2",
   "paths": [{"path": "crds", "directory": true, "recursive": true, "match": "^(a|b)\\.yaml$", "guard": "crd"}, {"path": "extra.yaml", "optional": true}],
   "exclude": [], "remote": {"fromLine": "1.4", "kustomization": "config/kustomization.yaml", "repo": "github.com/x/b", "directory": "crd", "pins": [{"tag": "v1.0.0", "commit": "0123456789abcdef0123456789abcdef01234567"}]}}}`)
	c := []byte(`{"schema": "prufyx.io/crd-version-target/v1", "target":
  {"project": "c", "name": "C", "repo": "github.com/x/c", "component": "pkg:github/x/c", "factProject": "c", "tagPrefixes": [""], "minFrom": "0.1",
   "paths": [{"path": "std/crd.yaml"}], "exclude": [], "declaredChannel": "standard", "channels": [{"name": "experimental", "paths": [{"path": "exp/crd.yaml"}]}]}}`)
	targets, err := crdversions.LoadTargets(fstest.MapFS{"target-a.json": {Data: a}, "target-c.json": {Data: c}})
	if err != nil {
		t.Fatal(err)
	}
	got := CRDTargets(targets)
	for _, want := range []string{
		"| `crd.version-removal.a` | CNCF | `github.com/x/a` | `vX.Y.Z`, then `X.Y.Z` | 1.2 | no | before 1.4: files matching `^(a\\|b)\\.yaml$` anywhere under `crds`, `extra.yaml` (when present); from 1.4: the files listed by `crd/kustomization.yaml` of `github.com/x/b`, at the tag `config/kustomization.yaml` names (pinned tags: 1) | 0 |",
		"| `crd.version-removal.c` | CNCF | `github.com/x/c` | `X.Y.Z` | 0.1 | no | channel `standard` (declared): `std/crd.yaml`; channel `experimental`, read only to keep the versions it still serves out of rules: `exp/crd.yaml` | 0 |",
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("missing row %s in\n%s", want, got)
		}
	}
}

// A listing with kinds shows them; a table without kinds renders as before.
func TestCustomResourcesRendersKinds(t *testing.T) {
	src := "https://github.com/x/a/blob/0123456789abcdef0123456789abcdef01234567/crds/a.yaml"
	row := func(kinds []string) []customresources.Project {
		return []customresources.Project{{Slug: "a", Catalog: customresources.CatalogCNCF, FactProject: "a", Component: "pkg:github/x/a", Groups: []customresources.Group{{Name: "a.example.io", Source: src, Kinds: kinds}}}}
	}
	if out := CustomResources(row(nil), nil); !strings.Contains(out, "| `a.example.io` |") {
		t.Fatalf("whole listing rendered unexpectedly:\n%s", out)
	}
	if out := CustomResources(row([]string{"Alpha", "Beta"}), nil); !strings.Contains(out, "| `a.example.io` (Alpha, Beta) |") {
		t.Fatalf("kinds not rendered:\n%s", out)
	}
}

func TestCRDTargetsRendersReleaseScheme(t *testing.T) {
	a := []byte(`{"schema": "prufyx.io/crd-version-target/v1", "target":
  {"project": "kamaji", "name": "Kamaji", "repo": "github.com/clastix/kamaji", "component": "pkg:github/clastix/kamaji", "factProject": "kamaji", "releaseScheme": "calver-edge", "minFrom": "24.7",
   "paths": [{"path": "crds/a.yaml"}], "exclude": []}}`)
	targets, err := crdversions.LoadTargets(fstest.MapFS{"target-kamaji.json": {Data: a}})
	if err != nil {
		t.Fatal(err)
	}
	want := "| `crd.version-removal.kamaji` | CNCF | `github.com/clastix/kamaji` | `edge-YY.M.N` or `YY.M.N-edge` (release scheme `calver-edge`) | 24.7 | no | `crds/a.yaml` | 0 |"
	if got := CRDTargets(targets); !strings.Contains(got, want+"\n") {
		t.Errorf("missing row %s in\n%s", want, got)
	}
}
