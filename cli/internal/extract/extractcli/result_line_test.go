// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kiteCRD is a definition of a group related to none of Argo CD's, under a
// name the inventory of the fixture does not hold.
const kiteCRD = `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: kites.gizmos.toybox.dev
spec:
  group: gizmos.toybox.dev
  names:
    kind: Kite
    plural: kites
  scope: Namespaced
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
`

// fooCRD is a definition of a group the target lists, under a name its
// inventory does not hold: the scan keeps it extra, and it keeps the pair
// from being attested.
const fooCRD = `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: foos.argoproj.io
spec:
  group: argoproj.io
  names:
    kind: Foo
    plural: foos
  scope: Namespaced
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
`

// argoFixtureWith is ownedArgoFixture with more files, path -> content, in
// every commit of the fixture.
func argoFixtureWith(t *testing.T, files map[string]string) string {
	t.Helper()
	dest, _ := ownedArgoFixture(t)
	commits := filepath.Join(dest, "github.com", "argoproj", "argo-cd", "commits")
	entries, err := os.ReadDir(commits)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatalf("no commit under %s", commits)
	}
	for _, e := range entries {
		for path, content := range files {
			full := filepath.Join(commits, e.Name(), filepath.FromSlash(path))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dest
}

// The result line of a run reports the attestations of an extractor that
// attests lines and, among them, the attested pairs that hold an unattributed
// finding, by where the finding lies. The counts before them keep their bytes:
// no rule and no vector comes from such a finding. A pair that is not attested
// is not counted, nor is a finding under a tree the proof clears (it is
// excluded there, as before this change). An extractor that attests nothing
// keeps its line. The run uses derived trees, as the pipeline does: a test or
// example tree is cleared, a tree under another default-named directory is
// refused and keeps its findings.
func TestRunResultLineReportsAttestations(t *testing.T) {
	const open, under, cleared = "kustomize/base/crds.yaml", "vendor/kite/crds.yaml", "examples/kite/crds.yaml"
	argoFixture, _ := ownedArgoFixture(t)
	kite := argoFixtureWith(t, map[string]string{open: kiteCRD})
	kiteUnder := argoFixtureWith(t, map[string]string{under: kiteCRD})
	kiteCleared := argoFixtureWith(t, map[string]string{cleared: kiteCRD})
	blocked := argoFixtureWith(t, map[string]string{open: kiteCRD, "kustomize/base/extra.yaml": fooCRD})
	const argo = "2 pairs (2 derived, 0 withheld), 2 rules, 6 vectors"
	for _, tc := range []struct{ name, id, fx, want string }{
		{"attested pairs without such a finding", "crd.version-removal.argo-cd", argoFixture, argo + ", 2 attestations -> "},
		{"attested pairs with a finding in the open tree", "crd.version-removal.argo-cd", kite,
			argo + ", 2 attestations (2 attested pairs hold an unattributed finding in the open tree, 0 under a default-excluded directory) -> "},
		{"attested pairs with a finding under a default-excluded directory", "crd.version-removal.argo-cd", kiteUnder,
			argo + ", 2 attestations (0 attested pairs hold an unattributed finding in the open tree, 2 under a default-excluded directory) -> "},
		{"a finding under a tree the proof clears is excluded and not counted", "crd.version-removal.argo-cd", kiteCleared, argo + ", 2 attestations -> "},
		{"a pair that is not attested is not counted", "crd.version-removal.argo-cd", blocked, argo + ", 0 attestations -> "},
		{"an attesting extractor with no attested pair", "crd.version-removal.strimzi", "../crdversions/testdata/strimzi",
			"1 pairs (1 derived, 0 withheld), 10 rules, 30 vectors, 0 attestations -> "},
		{"an extractor that attests nothing", "k8s.feature-gate-removal", fixture,
			"3 pairs (3 derived, 0 withheld), 15 rules, 45 vectors -> "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "out")
			code, out, errs := run("run", "--extractor", tc.id, "--fixture", tc.fx, "--out", dir, "--derived-at", "2026-10-04T00:00:00Z")
			line, _, _ := strings.Cut(out, "\n")
			if code != 0 || !strings.Contains(line, tc.want) {
				t.Fatalf("%s: %d %q %s", tc.id, code, line, errs)
			}
			// A line without a counted pair names the class not at all and,
			// for an extractor that attests nothing, attestations not at all.
			switch tc.name {
			case "an extractor that attests nothing":
				if strings.Contains(line, "attestation") {
					t.Fatalf("the line of an extractor that attests nothing names attestations: %q", line)
				}
			case "attested pairs with a finding in the open tree", "attested pairs with a finding under a default-excluded directory":
			default:
				if strings.Contains(line, "unattributed") {
					t.Fatalf("the line counts a pair it must not: %q", line)
				}
			}
		})
	}
}
