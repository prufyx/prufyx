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

const (
	chartV1 = "apiVersion: v1\nname: app\nversion: 1.0.0\n"
	chartV2 = "apiVersion: v2\nname: app\nversion: 1.0.0\n"
)

// depOn is a dependency block that names one dependency from repository.
func depOn(repository string) string {
	return "dependencies:\n- name: crds\n  version: 1.0.0\n  repository: \"" + repository + "\"\n"
}

// The dependency block of deploy/charts/external-secrets/Chart.yaml of
// external-secrets at v2.15.0. The definitions of the dependency are not
// read, pinned version or not, so the pair gets no line attestation.
func TestChartDependencyLeavesLineUnattested(t *testing.T) {
	proof := chartPair(t, map[string]string{
		"deploy/charts/external-secrets/Chart.yaml": "apiVersion: v2\nname: external-secrets\nversion: \"2.14.0\"\ndependencies:\n  - name: bitwarden-sdk-server\n    version: v0.6.0\n    repository: oci://ghcr.io/external-secrets/charts\n    condition: bitwarden-sdk-server.enabled\n",
	})
	if proof.Completeness.Attestable {
		t.Fatalf("attestable with an unread dependency: %+v", proof.To.Scan.Findings)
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

// Every way a chart file can name, or may name, a dependency whose
// definitions the scan does not read.
func TestUnreadChartDependencyBlocksAttestation(t *testing.T) {
	v1 := func(requirements string) map[string]string {
		return map[string]string{"charts/app/Chart.yaml": chartV1, "charts/app/requirements.yaml": requirements}
	}
	v2 := func(chart string) map[string]string {
		return map[string]string{"charts/app/Chart.yaml": chart}
	}
	for name, files := range map[string]map[string]string{
		"requirements remote":                  v1(depOn("https://charts.example.io")),
		"requirements oci":                     v1(depOn("oci://example.io/charts")),
		"requirements at name":                 v1(depOn("@stable")),
		"requirements alias name":              v1(depOn("alias:stable")),
		"chart at name":                        v2(chartV2 + depOn("@stable")),
		"chart alias name":                     v2(chartV2 + depOn("alias:stable")),
		"chart bare name":                      v2(chartV2 + depOn("stable")),
		"requirements file outside the tree":   v1(depOn("file://../../../other")),
		"requirements file absolute":           v1(depOn("file:///srv/other")),
		"requirements file with no path":       v1(depOn("file://")),
		"chart file outside the tree":          v2(chartV2 + depOn("file://../../../other")),
		"chart file absolute":                  v2(chartV2 + depOn("file:///srv/other")),
		"root chart file outside the tree":     {"Chart.yaml": chartV2 + depOn("file://..")},
		"requirements unparsable":              v1("dependencies: [\n"),
		"requirements templated":               v1("dependencies:\n- name: {{ .Name }}\n"),
		"requirements two documents":           v1("dependencies: []\n---\n" + depOn("https://charts.example.io")),
		"requirements not a mapping":           v1("- name: crds\n  repository: https://charts.example.io\n"),
		"requirements dependencies a mapping":  v1("dependencies:\n  name: crds\n  repository: https://charts.example.io\n"),
		"requirements dependency a string":     v1("dependencies:\n- crds\n"),
		"requirements repository a number":     v1("dependencies:\n- name: crds\n  repository: 5\n"),
		"requirements repository other case":   v1("dependencies:\n- name: crds\n  Repository: https://charts.example.io\n"),
		"requirements dependencies other case": v1("Dependencies:\n- name: crds\n  repository: https://charts.example.io\n"),
		"requirements quoted key":              v1("\"dependencies\":\n- name: crds\n  repository: https://charts.example.io\n"),
		"requirements flow style":              v1("{dependencies: [{name: crds, repository: \"https://charts.example.io\"}]}\n"),
		"chart quoted key":                     v2(chartV2 + "\"dependencies\":\n- name: crds\n  repository: https://charts.example.io\n"),
		"chart flow style":                     v2("{apiVersion: v2, name: app, version: 1.0.0, dependencies: [{name: crds, repository: \"https://charts.example.io\"}]}\n"),
		"chart unparsable":                     v2("apiVersion: v2\n\"dependencies\": [\n"),
		"chart two documents":                  v2(chartV2 + "---\n" + depOn("https://charts.example.io")),
	} {
		t.Run(name, func(t *testing.T) {
			proof := chartPair(t, files)
			if proof.Completeness.Attestable {
				t.Fatalf("attestable with an unread dependency: %+v", proof.To.Scan.Findings)
			}
		})
	}
}

// Controls: charts that name nothing outside the tree stay attestable.
func TestReadChartStaysAttestable(t *testing.T) {
	lib := "apiVersion: v2\nname: lib\nversion: 1.0.0\n"
	for name, files := range map[string]map[string]string{
		"no dependencies, v1":       {"charts/app/Chart.yaml": chartV1},
		"no dependencies, v2":       {"charts/app/Chart.yaml": chartV2},
		"empty requirements":        {"charts/app/Chart.yaml": chartV1, "charts/app/requirements.yaml": ""},
		"empty dependency list":     {"charts/app/Chart.yaml": chartV1, "charts/app/requirements.yaml": "dependencies: []\n"},
		"null dependencies":         {"charts/app/Chart.yaml": chartV2 + "dependencies:\n"},
		"no repository":             {"charts/app/Chart.yaml": chartV2 + "dependencies:\n- name: lib\n  version: 1.0.0\n"},
		"chart file in tree":        {"charts/app/Chart.yaml": chartV2 + depOn("file://../lib"), "charts/lib/Chart.yaml": lib},
		"requirements file in tree": {"charts/app/Chart.yaml": chartV1, "charts/app/requirements.yaml": depOn("file://../lib"), "charts/lib/Chart.yaml": lib},
	} {
		t.Run(name, func(t *testing.T) {
			proof := chartPair(t, files)
			if !proof.Completeness.Attestable {
				t.Fatalf("not attestable: %s", strings.Join(proof.Completeness.Reasons, "; "))
			}
		})
	}
}
