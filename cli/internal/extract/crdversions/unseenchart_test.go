// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"
)

// Three ways a chart can take definitions from somewhere the scan does not
// look. Each must leave a finding and no line attestation.

// wantBlockedAt fails unless the later release has a finding at p and the pair
// is not attestable.
func wantBlockedAt(t *testing.T, proof PairProof, p string) {
	t.Helper()
	if _, ok := laterFinding(proof, p); !ok {
		t.Errorf("no finding at %s: %+v", p, proof.To.Scan.Findings)
	}
	if proof.Completeness.Attestable {
		t.Errorf("attestable with unread chart content at %s", p)
	}
}

func wantAttestable(t *testing.T, proof PairProof) {
	t.Helper()
	if !proof.Completeness.Attestable {
		t.Fatalf("not attestable: %s", strings.Join(proof.Completeness.Reasons, "; "))
	}
}

// A packed chart in a charts directory may be a symbolic link to an archive
// that lies in no charts directory. Helm follows the link.
func TestSymlinkedPackedChartBlocksAttestation(t *testing.T) {
	const link = "charts/app/charts/crds.tgz"
	proof := linkedChartPair(t, synthTarget(), map[string]string{
		"charts/app/Chart.yaml": chartV2,
		"dist/crds.tgz":         "binary",
		link:                    "../../../dist/crds.tgz",
	}, link)
	wantBlockedAt(t, proof, link)
}

// Control: an archive in no charts directory, with no link to it, is no chart
// dependency.
func TestPackedChartOutsideChartsStaysAttestable(t *testing.T) {
	wantAttestable(t, chartPair(t, map[string]string{
		"charts/app/Chart.yaml": chartV2,
		"dist/crds.tgz":         "binary",
	}))
}

// localDep is a dependency without a repository: Helm takes it from the
// chart's own charts directory.
const localDep = "dependencies:\n- name: crds\n  version: 1.0.0\n"

// A dependency without a repository that is not in the charts directory is put
// there by a build step, so its definitions are not in the tree.
func TestMissingLocalDependencyBlocksAttestation(t *testing.T) {
	const chart = "charts/app/Chart.yaml"
	wantBlockedAt(t, chartPair(t, map[string]string{chart: chartV2 + localDep}), chart)
}

// Control: the same dependency, present in the charts directory.
func TestPresentLocalDependencyStaysAttestable(t *testing.T) {
	wantAttestable(t, chartPair(t, map[string]string{
		"charts/app/Chart.yaml":             chartV2 + localDep,
		"charts/app/charts/crds/Chart.yaml": "apiVersion: v2\nname: crds\nversion: 1.0.0\n",
	}))
}

// templateChartNames are chart files that a release step renders to
// Chart.yaml.
var templateChartNames = []string{"Chart.template.yaml", "Chart.yaml.gotmpl"}

// A template of a chart file names dependencies as the rendered file will.
func TestTemplateNamedChartFileBlocksAttestation(t *testing.T) {
	for _, name := range templateChartNames {
		t.Run(name, func(t *testing.T) {
			p := "deploy/charts/app/" + name
			wantBlockedAt(t, chartPair(t, map[string]string{p: chartV2 + depOn("https://charts.example.io")}), p)
		})
	}
}

// Control: the same template without dependencies.
func TestTemplateNamedChartFileWithoutDependenciesStaysAttestable(t *testing.T) {
	for _, name := range templateChartNames {
		t.Run(name, func(t *testing.T) {
			wantAttestable(t, chartPair(t, map[string]string{"deploy/charts/app/" + name: chartV2}))
		})
	}
}
