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

// unattributedArgoFixture is ownedArgoFixture with one more file, file at
// path, in every commit of the fixture: outside the listed paths of the
// target, the scan gives it the class unattributed.
func unattributedArgoFixture(t *testing.T, path, file string) string {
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
		full := filepath.Join(commits, e.Name(), filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(file), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dest
}

// The result line of a run reports the attestations of an extractor that
// attests lines and, among them, the attested pairs that hold an unattributed
// finding, by where the finding lies. The counts before them keep their bytes:
// no rule and no vector comes from such a finding. An extractor that attests
// nothing keeps its line. Written before the change: the rows with an
// attestation term are red by assertion until it lands.
func TestRunResultLineReportsAttestations(t *testing.T) {
	argoFixture, _ := ownedArgoFixture(t)
	kite := unattributedArgoFixture(t, "kustomize/base/crds.yaml", kiteCRD)
	under := unattributedArgoFixture(t, "examples/kite/crds.yaml", kiteCRD)
	const argo = "2 pairs (2 derived, 0 withheld), 2 rules, 6 vectors"
	for _, tc := range []struct{ name, id, fx, want string }{
		{"attested pairs without such a finding", "crd.version-removal.argo-cd", argoFixture, argo + ", 2 attestations -> "},
		{"attested pairs with a finding in the open tree", "crd.version-removal.argo-cd", kite,
			argo + ", 2 attestations (2 attested pairs hold an unattributed finding in the open tree, 0 under a default-excluded directory) -> "},
		{"attested pairs with a finding under a default-excluded directory", "crd.version-removal.argo-cd", under,
			argo + ", 2 attestations (0 attested pairs hold an unattributed finding in the open tree, 2 under a default-excluded directory) -> "},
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
			if tc.id == "k8s.feature-gate-removal" && strings.Contains(line, "attestation") {
				t.Fatalf("the line of an extractor that attests nothing names attestations: %q", line)
			}
		})
	}
}
