// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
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

// linkedChartPair is chartPair where the listed paths are symbolic links (the
// file content is then the link's target path).
func linkedChartPair(t *testing.T, tg Target, extra map[string]string, links ...string) PairProof {
	t.Helper()
	files := map[string]string{"deploy/crds/a.yaml": crd("Alpha", "v1")}
	for p, c := range extra {
		files[p] = c
	}
	s := newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})
	src := linkedSynth{s, map[string]bool{}}
	for _, l := range links {
		src.links[l] = true
	}
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup))
	out, err := extract.Run(context.Background(), x, ReleaseTags(New(tg), src), src, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived {
		t.Fatalf("pair %s %q", p.Status, p.Reason)
	}
	return proof
}

// linkedSynth lists the named paths as symbolic links.
type linkedSynth struct {
	synthRepo
	links map[string]bool
}

func (l linkedSynth) List(r extract.RepoRef, c, d string) ([]extract.TreeEntry, error) {
	es, err := l.synthRepo.List(r, c, d)
	for i := range es {
		if l.links[es[i].Path] {
			es[i].Mode = "120000"
		}
	}
	return es, err
}

// laterFinding is the finding of the later release's scan at p.
func laterFinding(proof PairProof, p string) (Finding, bool) {
	for _, f := range proof.To.Scan.Findings {
		if f.Path == p {
			return f, true
		}
	}
	return Finding{}, false
}

// Helm follows a chart file that is a symbolic link; the scan does not, so its
// dependencies are unread and the pair must not be attestable.
func TestSymlinkedChartFileBlocksAttestation(t *testing.T) {
	for name, c := range map[string]struct {
		link    string
		exclude []Exclusion
		files   map[string]string
	}{
		"chart file":        {link: "charts/app/Chart.yaml"},
		"requirements file": {link: "charts/app/requirements.yaml", files: map[string]string{"charts/app/Chart.yaml": chartV1}},
		"root chart file":   {link: "Chart.yaml"},
		"default-excluded":  {link: "examples/app/Chart.yaml"},
		"defines none":      {link: "fixtures-x/app/Chart.yaml", exclude: []Exclusion{{Path: "fixtures-x/", DefinesNone: true}}},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{c.link: "../shared/chart.yaml"}
			for p, content := range c.files {
				files[p] = content
			}
			proof := linkedChartPair(t, synthTarget(c.exclude...), files, c.link)
			f, ok := laterFinding(proof, c.link)
			if !ok || f.Class != ClassUnread {
				t.Fatalf("finding %+v %v, want class unread", f, ok)
			}
			if proof.Completeness.Attestable {
				t.Fatalf("attestable with an unread chart file: %+v", proof.To.Scan.Findings)
			}
		})
	}
}

// Under a reviewed exclusion a symlinked chart file is recorded as unread
// content; as with any unread file there, it does not block attestation.
func TestSymlinkedChartFileUnderExclusionIsRecorded(t *testing.T) {
	const link = "fixtures-x/app/Chart.yaml"
	proof := linkedChartPair(t, synthTarget(Exclusion{Path: "fixtures-x/"}), map[string]string{link: "../shared/chart.yaml"}, link)
	f, ok := laterFinding(proof, link)
	if !ok || f.Class != ClassExcludedUnread || f.Location != "fixtures-x/" {
		t.Fatalf("finding %+v %v, want class excluded-unread", f, ok)
	}
	if !proof.Completeness.Attestable {
		t.Fatalf("not attestable: %s", strings.Join(proof.Completeness.Reasons, "; "))
	}
}

// Control: a symbolic link that is no chart file is still not a finding.
func TestSymlinkedOtherFileStaysAttestable(t *testing.T) {
	const link = "charts/app/values.yaml"
	proof := linkedChartPair(t, synthTarget(), map[string]string{"charts/app/Chart.yaml": chartV2, link: "../shared/values.yaml"}, link)
	if f, ok := laterFinding(proof, link); ok || !proof.Completeness.Attestable {
		t.Fatalf("finding %+v, attestable %v: %s", f, proof.Completeness.Attestable, strings.Join(proof.Completeness.Reasons, "; "))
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
