// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// chartPair runs two releases whose listed definitions do not change and
// that both hold the given extra files.
func chartPair(t *testing.T, extra map[string]string) PairProof {
	t.Helper()
	files := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
	for p, c := range extra {
		files[p] = c
	}
	s := newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})
	p, proof := pairOf(t, runSynth(t, synthTarget(), s), "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived {
		t.Fatalf("pair %s %q", p.Status, p.Reason)
	}
	return proof
}

// The dependency block of deploy/charts/external-secrets/Chart.yaml of
// external-secrets at v2.15.0. The pair gets no line attestation today,
// because the definitions of the dependency are not read. This test fails
// until they are read; ignoring the dependency must not turn it green.
func TestChartDependencyLeavesLineUnattested(t *testing.T) {
	proof := chartPair(t, map[string]string{
		"deploy/charts/external-secrets/Chart.yaml": "apiVersion: v2\nname: external-secrets\nversion: \"2.14.0\"\ndependencies:\n  - name: bitwarden-sdk-server\n    version: v0.6.0\n    repository: oci://ghcr.io/external-secrets/charts\n    condition: bitwarden-sdk-server.enabled\n",
	})
	if !proof.Completeness.Attestable {
		t.Fatalf("not attestable: %s", strings.Join(proof.Completeness.Reasons, "; "))
	}
}

// A chart of apiVersion v1 names its dependencies in requirements.yaml. A
// dependency from another repository named there is as unread as one named
// in Chart.yaml, so the pair must not be attestable.
func TestRequirementsDependencyBlocksAttestation(t *testing.T) {
	proof := chartPair(t, map[string]string{
		"charts/app/Chart.yaml":        "apiVersion: v1\nname: app\nversion: 1.0.0\n",
		"charts/app/requirements.yaml": "dependencies:\n- name: crds\n  version: 1.0.0\n  repository: https://charts.example.io\n",
	})
	if proof.Completeness.Attestable {
		t.Fatalf("attestable with an unread dependency: %+v", proof.To.Scan.Findings)
	}
}
