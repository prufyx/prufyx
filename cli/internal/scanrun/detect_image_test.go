// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A label that the image contradicts is a VERSION_CONFLICT gap, takes no
// version, and the note names both versions.
func TestDetectCurrentImageDisagreement(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	lookup := func() (chartLookup, error) { return fakeCharts{}, nil }
	effective := scanconfig.Effective{Target: map[string]scanconfig.Value[string]{"argo-cd": {Value: "9.9.9", Set: true, Source: scanconfig.FromFlag}}}
	report := &scanreport.Report{}
	docs := []intake.Document{podWorkload(appLabels("argo-cd", "2.12.0"), nil, []string{"quay.io/example/argocd:2.13.0"}, nil)}
	if err := detectCurrent(&effective, nil, docs, now, report, lookup, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := effective.Current["argo-cd"]; ok {
		t.Fatal("a contradicted label produced a version")
	}
	if len(report.Gaps) != 1 || report.Gaps[0].Reason != scanreport.ReasonVersionConflict {
		t.Fatalf("gaps = %v", report.Gaps)
	}
	if len(report.Notes) != 1 || !strings.Contains(report.Notes[0], "2.12.0") || !strings.Contains(report.Notes[0], "2.13.0") || !strings.Contains(report.Notes[0], labelAppVersion) {
		t.Fatalf("notes = %v", report.Notes)
	}
}

const digestSuffix = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// podWorkload is a Deployment whose object and pod template carry labels and
// whose pod template runs the given regular and init container images.
func podWorkload(labels, templateLabels map[string]any, images []string, initImages []string) intake.Document {
	container := func(name, image string) map[string]any {
		return map[string]any{"name": name, "image": image}
	}
	var regular, init []any
	for i, image := range images {
		regular = append(regular, container("c"+string(rune('a'+i)), image))
	}
	for i, image := range initImages {
		init = append(init, container("i"+string(rune('a'+i)), image))
	}
	spec := map[string]any{}
	if regular != nil {
		spec["containers"] = regular
	}
	if init != nil {
		spec["initContainers"] = init
	}
	template := map[string]any{"spec": spec}
	if templateLabels != nil {
		template["metadata"] = map[string]any{"labels": templateLabels}
	}
	return intake.Document{APIVersion: "apps/v1", Kind: "Deployment", Name: "x", Value: map[string]any{
		"metadata": map[string]any{"labels": labels},
		"spec":     map[string]any{"template": template},
	}}
}

// imageGuardCase is one workload set judged for a project. Each case must
// detect no version; conflict says whether the image contradicts the label.
type imageGuardCase struct {
	name     string
	docs     []intake.Document
	conflict bool
	// mention lists the versions the notes of a conflict must name.
	mention []string
}

func chartLabels(chart string) map[string]any { return map[string]any{labelHelmChart: chart} }

func TestDetectImageGuardAppLabel(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	label := appLabels("argo-cd", "2.12.0")
	const repo = "quay.io/example/argocd"
	cases := []imageGuardCase{
		{name: "other tag", docs: []intake.Document{podWorkload(label, nil, []string{repo + ":2.13.0"}, nil)}, conflict: true, mention: []string{"2.12.0", "2.13.0"}},
		{name: "no container", docs: []intake.Document{podWorkload(label, nil, nil, nil)}},
		{name: "digest only", docs: []intake.Document{podWorkload(label, nil, []string{repo + digestSuffix}, nil)}},
		{name: "tag beside a digest", docs: []intake.Document{podWorkload(label, nil, []string{repo + ":2.12.0" + digestSuffix}, nil)}},
		{name: "latest tag", docs: []intake.Document{podWorkload(label, nil, []string{repo + ":latest"}, nil)}},
		{name: "no tag", docs: []intake.Document{podWorkload(label, nil, []string{repo}, nil)}},
		{name: "matching tag only in an init container", docs: []intake.Document{podWorkload(label, nil, nil, []string{repo + ":2.12.0"})}},
		{name: "matching tag in init, other tag in container", docs: []intake.Document{podWorkload(label, nil, []string{repo + ":2.13.0"}, []string{repo + ":2.12.0"})}, conflict: true, mention: []string{"2.12.0", "2.13.0"}},
		{name: "one container agrees, one has no tag", docs: []intake.Document{podWorkload(label, nil, []string{repo + ":2.12.0", "quay.io/example/side"}, nil)}},
		{name: "registry with a port and no tag", docs: []intake.Document{podWorkload(label, nil, []string{"registry.local:5000/example/argocd"}, nil)}},
		{name: "registry with a port, other tag", docs: []intake.Document{podWorkload(label, nil, []string{"registry.local:5000/example/argocd:2.13.0"}, nil)}, conflict: true, mention: []string{"2.12.0", "2.13.0"}},
		{name: "template label judged by its own pod template", docs: []intake.Document{podWorkload(nil, label, []string{repo + ":2.13.0"}, nil)}, conflict: true, mention: []string{"2.12.0", "2.13.0"}},
		{name: "two workloads with different versions", docs: []intake.Document{
			podWorkload(label, nil, []string{repo + ":2.12.0"}, nil),
			podWorkload(appLabels("argo-cd", "2.13.0"), nil, []string{repo + ":2.13.0"}, nil),
		}, conflict: true, mention: []string{"2.12.0", "2.13.0"}},
		{name: "one workload confirmed, another without an image", docs: []intake.Document{
			podWorkload(label, nil, []string{repo + ":2.12.0"}, nil),
			podWorkload(label, nil, nil, nil),
		}, conflict: true, mention: []string{"2.12.0"}},
		{name: "pre-release tag is no evidence", docs: []intake.Document{podWorkload(label, nil, []string{repo + ":2.12.0-rc1"}, nil)}},
		{name: "provider build is no evidence", docs: []intake.Document{podWorkload(label, nil, []string{"gke.gcr.io/example/argocd:2.12.0"}, nil)}},
		{name: "image of another project is no evidence", docs: []intake.Document{podWorkload(label, nil, []string{"ghcr.io/kedacore/keda:2.12.0"}, nil)}},
	}
	runImageGuard(t, "argo-cd", cases, now)
}

func TestDetectImageGuardChartLabel(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	label := chartLabels("keda-2.17.0")
	const repo = "ghcr.io/kedacore/keda"
	cases := []imageGuardCase{
		{name: "other tag", docs: []intake.Document{podWorkload(label, nil, []string{repo + ":2.16.0"}, nil)}, conflict: true, mention: []string{"2.17.0", "2.16.0"}},
		{name: "no container", docs: []intake.Document{podWorkload(label, nil, nil, nil)}},
		{name: "digest only", docs: []intake.Document{podWorkload(label, nil, []string{repo + digestSuffix}, nil)}},
		{name: "tag beside a digest the row does not trust", docs: []intake.Document{podWorkload(label, nil, []string{repo + ":2.17.0" + digestSuffix}, nil)}},
		{name: "unknown repository", docs: []intake.Document{podWorkload(label, nil, []string{"example.com/other/keda:2.17.0"}, nil)}},
		{name: "matching image only in an init container", docs: []intake.Document{podWorkload(label, nil, []string{"example.com/other/side:1.0.0"}, []string{repo + ":2.17.0"})}},
		{name: "registry with a port is another repository", docs: []intake.Document{podWorkload(label, nil, []string{"ghcr.io:5000/kedacore/keda:2.17.0"}, nil)}},
		{name: "leading v is not the row's scheme", docs: []intake.Document{podWorkload(label, nil, []string{repo + ":v2.17.0"}, nil)}},
		{name: "object label judged by its own pod template", docs: []intake.Document{podWorkload(label, nil, []string{repo + ":2.16.0"}, nil)}, conflict: true, mention: []string{"2.17.0", "2.16.0"}},
		{name: "two workloads with different versions", docs: []intake.Document{
			podWorkload(label, nil, []string{repo + ":2.17.0"}, nil),
			podWorkload(label, nil, []string{repo + ":2.16.0"}, nil),
		}, conflict: true, mention: []string{"2.17.0", "2.16.0"}},
		{name: "recognised image with a v prefix", docs: []intake.Document{podWorkload(appLabels("keda", "2.17.0"), nil, []string{repo + ":v2.17.0"}, nil)}},
	}
	runImageGuard(t, "keda", cases, now)
}

func runImageGuard(t *testing.T, slug string, cases []imageGuardCase, now time.Time) {
	t.Helper()
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			got := detectVersions(test.docs, []string{slug}, fakeCharts{}, now)[slug]
			if got.Version != "" {
				t.Fatalf("detected %q from %v, want no version (%+v)", got.Version, got.Signals, got)
			}
			if got.Conflict != test.conflict {
				t.Fatalf("conflict = %v, want %v (%+v)", got.Conflict, test.conflict, got)
			}
			effective := scanconfig.Effective{Target: map[string]scanconfig.Value[string]{slug: {Value: "9.9.9", Set: true, Source: scanconfig.FromFlag}}}
			report := &scanreport.Report{}
			if err := detectCurrent(&effective, nil, test.docs, now, report, func() (chartLookup, error) { return fakeCharts{}, nil }, false); err != nil {
				t.Fatal(err)
			}
			notes := strings.Join(report.Notes, "\n")
			for _, version := range test.mention {
				if !strings.Contains(notes, version) {
					t.Fatalf("the notes do not name %s: %q", version, notes)
				}
			}
		})
	}
}

// The image confirms the label: the version is detected.
func TestDetectImageConfirmsLabel(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		slug    string
		doc     intake.Document
		version string
		signals []string
	}{
		{"unrecognised image, same tag", "argo-cd", podWorkload(appLabels("argo-cd", "2.12.0"), nil, []string{"quay.io/example/argocd:2.12.0"}, nil), "2.12.0", []string{signalAppLabel}},
		{"unrecognised image, v tag and v label", "argo-cd", podWorkload(appLabels("argo-cd", "v2.12.0"), nil, []string{"quay.io/example/argocd:v2.12.0"}, nil), "2.12.0", []string{signalAppLabel}},
		{"registry with a port", "argo-cd", podWorkload(appLabels("argo-cd", "2.12.0"), nil, []string{"registry.local:5000/example/argocd:2.12.0"}, nil), "2.12.0", []string{signalAppLabel}},
		{"template label", "argo-cd", podWorkload(nil, appLabels("argo-cd", "2.12.0"), []string{"quay.io/example/argocd:2.12.0"}, nil), "2.12.0", []string{signalAppLabel}},
		{"init container with another tag is ignored", "argo-cd", podWorkload(appLabels("argo-cd", "2.12.0"), nil, []string{"quay.io/example/argocd:2.12.0"}, []string{"quay.io/example/init:0.1.0"}), "2.12.0", []string{signalAppLabel}},
		{"recognised image, same version", "keda", podWorkload(appLabels("keda", "2.17.0"), nil, []string{"ghcr.io/kedacore/keda:2.17.0"}, nil), "2.17.0", []string{signalAppLabel}},
		{"chart label, recognised image at the mapped version", "keda", podWorkload(chartLabels("keda-2.17.0"), nil, []string{"ghcr.io/kedacore/keda:2.17.0"}, nil), "2.17.0", []string{signalHelmChart}},
		{"both labels, recognised image", "keda", podWorkload(map[string]any{labelHelmChart: "keda-2.17.0", labelAppName: "keda", labelAppVersion: "2.17.0"}, nil, []string{"ghcr.io/kedacore/keda:2.17.0"}, nil), "2.17.0", []string{signalAppLabel, signalHelmChart}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := detectVersions([]intake.Document{test.doc}, []string{test.slug}, fakeCharts{}, now)[test.slug]
			if got.Version != test.version || got.Conflict || strings.Join(got.Signals, ",") != strings.Join(test.signals, ",") {
				t.Fatalf("got %+v, want %s from %v", got, test.version, test.signals)
			}
		})
	}
}

// crossplaneScan scans testdata/label-older-than-image-crossplane.yaml (label
// 1.20.0, image v2.0.0, one EnvironmentConfig that the 1.20 to 2.0 removal
// rules hit) with the image tag replaced when imageTag is not v2.0.0.
func crossplaneScan(t *testing.T, imageTag string) Result {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "label-older-than-image-crossplane.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	manifest := strings.Replace(string(raw), "crossplane:v2.0.0", "crossplane:"+imageTag, 1)
	_, paths := files(t, map[string]string{"crossplane.yaml": manifest})
	return mustScan(t, newKnowledge(t, knowledgeOptions{}), append(append([]string{}, paths...), "--now", testNow, "--to", "crossplane=2.0.1")...)
}

// The label says 1.20.0 but the image already runs 2.0.0, so the scan must
// not judge a 1.20.0 to 2.0.1 upgrade and block on its removed resources.
func TestScanLabelOlderThanImageIsNotBlocked(t *testing.T) {
	t.Parallel()
	result := crossplaneScan(t, "v2.0.0")
	report := result.Report
	if result.Exit == 10 || report.Verdict == scanreport.VerdictBlocked || report.Verdict == scanreport.VerdictPass || len(report.Findings) != 0 {
		t.Fatalf("exit %d verdict %s findings %+v gaps %v", result.Exit, report.Verdict, report.Findings, gapReasons(report))
	}
	conflict := false
	for _, gap := range report.Gaps {
		conflict = conflict || (gap.Component == "crossplane" && gap.Reason == scanreport.ReasonVersionConflict)
	}
	if !conflict {
		t.Fatalf("no VERSION_CONFLICT gap: %v", gapReasons(report))
	}
	notes := strings.Join(report.Notes, "\n")
	if !strings.Contains(notes, "1.20.0") || !strings.Contains(notes, "2.0.0") {
		t.Fatalf("the notes name only one of the two versions: %q", notes)
	}
	for _, component := range report.Inventory {
		if component.Name == "crossplane" && component.Current != "" {
			t.Fatalf("current version %q was taken", component.Current)
		}
	}
}

// Control: the image agrees with the label, so the old version is judged and
// the removed resource still blocks.
func TestScanLabelConfirmedByImageStillBlocks(t *testing.T) {
	t.Parallel()
	result := crossplaneScan(t, "v1.20.0")
	report := result.Report
	if result.Exit != 10 || report.Verdict != scanreport.VerdictBlocked || len(report.Findings) == 0 {
		t.Fatalf("exit %d verdict %s findings %+v gaps %v notes %v", result.Exit, report.Verdict, report.Findings, gapReasons(report), report.Notes)
	}
}
