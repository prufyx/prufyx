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

// plainWorkload is a workload of the given kind without any label whose pod
// template (or, for a bare Pod, spec) runs the given images.
func plainWorkload(kind string, images, initImages []string) intake.Document {
	containers := func(list []string) []any {
		var out []any
		for i, image := range list {
			out = append(out, map[string]any{"name": "c" + string(rune('a'+i)), "image": image})
		}
		return out
	}
	spec := map[string]any{"containers": containers(images)}
	if len(initImages) > 0 {
		spec["initContainers"] = containers(initImages)
	}
	document := intake.Document{Kind: kind, Name: "other"}
	switch kind {
	case "Pod":
		document.APIVersion = "v1"
		document.Value = map[string]any{"metadata": map[string]any{}, "spec": spec}
	case "CronJob":
		document.APIVersion = "batch/v1"
		document.Value = map[string]any{"spec": map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": spec}}}}}
	case "Job":
		document.APIVersion = "batch/v1"
		document.Value = map[string]any{"spec": map[string]any{"template": map[string]any{"spec": spec}}}
	default:
		document.APIVersion = "apps/v1"
		document.Value = map[string]any{"spec": map[string]any{"template": map[string]any{"spec": spec}}}
	}
	return document
}

const (
	crossplaneRepo = "xpkg.crossplane.io/crossplane/crossplane"
)

// confirmedCrossplane is a labelled workload whose image confirms 1.20.0. The
// image table has no crossplane row, so the repository is the only link to
// the other workloads.
func confirmedCrossplane() intake.Document {
	return podWorkload(appLabels("crossplane", "1.20.0"), nil, []string{crossplaneRepo + ":v1.20.0"}, nil)
}

func TestDetectOtherWorkloadContradicts(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"} {
		t.Run(kind+" with another tag", func(t *testing.T) {
			docs := []intake.Document{confirmedCrossplane(), plainWorkload(kind, []string{crossplaneRepo + ":v2.0.0"}, nil)}
			got := detectVersions(docs, []string{"crossplane"}, fakeCharts{}, now)["crossplane"]
			if got.Version != "" || !got.Conflict {
				t.Fatalf("got %+v, want a conflict and no version", got)
			}
			effective := scanconfig.Effective{Target: map[string]scanconfig.Value[string]{"crossplane": {Value: "2.0.1", Set: true, Source: scanconfig.FromFlag}}}
			report := &scanreport.Report{}
			if err := detectCurrent(&effective, nil, docs, now, report, func() (chartLookup, error) { return fakeCharts{}, nil }, false); err != nil {
				t.Fatal(err)
			}
			notes := strings.Join(report.Notes, "\n")
			if _, ok := effective.Current["crossplane"]; ok || !strings.Contains(notes, "1.20.0") || !strings.Contains(notes, "2.0.0") {
				t.Fatalf("current %v notes %q", effective.Current, notes)
			}
		})
	}
	unreadable := map[string]string{
		"digest only":    crossplaneRepo + digestSuffix,
		"latest":         crossplaneRepo + ":latest",
		"no tag":         crossplaneRepo,
		"tag and digest": crossplaneRepo + ":v1.20.0" + digestSuffix,
	}
	for name, image := range unreadable {
		t.Run("another workload, "+name, func(t *testing.T) {
			docs := []intake.Document{confirmedCrossplane(), plainWorkload("Deployment", []string{image}, nil)}
			got := detectVersions(docs, []string{"crossplane"}, fakeCharts{}, now)["crossplane"]
			if got.Version != "" || !got.Conflict {
				t.Fatalf("got %+v, want a conflict and no version", got)
			}
		})
	}
	t.Run("recognised image of the project in another workload", func(t *testing.T) {
		docs := []intake.Document{
			podWorkload(appLabels("keda", "2.17.0"), nil, []string{"ghcr.io/kedacore/keda:2.17.0"}, nil),
			plainWorkload("CronJob", []string{"ghcr.io/kedacore/keda:2.16.0"}, nil),
		}
		got := detectVersions(docs, []string{"keda"}, fakeCharts{}, now)["keda"]
		if got.Version != "" || !got.Conflict {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("chart label confirmed, another workload runs another version", func(t *testing.T) {
		docs := []intake.Document{
			podWorkload(chartLabels("keda-2.17.0"), nil, []string{"ghcr.io/kedacore/keda:2.17.0"}, nil),
			plainWorkload("StatefulSet", []string{"ghcr.io/kedacore/keda:2.16.0"}, nil),
		}
		got := detectVersions(docs, []string{"keda"}, fakeCharts{}, now)["keda"]
		if got.Version != "" || !got.Conflict {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("recognised image without a readable version in another workload", func(t *testing.T) {
		docs := []intake.Document{
			podWorkload(appLabels("keda", "2.17.0"), nil, []string{"ghcr.io/kedacore/keda:2.17.0"}, nil),
			plainWorkload("Deployment", []string{"ghcr.io/kedacore/keda:latest"}, nil),
		}
		got := detectVersions(docs, []string{"keda"}, fakeCharts{}, now)["keda"]
		if got.Version != "" || !got.Conflict {
			t.Fatalf("got %+v", got)
		}
	})
}

// Other workloads that say nothing against the label leave it alone, and
// init containers are never read.
func TestDetectOtherWorkloadLeavesLabelAlone(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	tests := map[string][]intake.Document{
		"same version":               {confirmedCrossplane(), plainWorkload("Deployment", []string{crossplaneRepo + ":v1.20.0"}, nil)},
		"another repository":         {confirmedCrossplane(), plainWorkload("Deployment", []string{"quay.io/example/other:v9.9.9"}, nil)},
		"init container only":        {confirmedCrossplane(), plainWorkload("Deployment", []string{"quay.io/example/other:v9.9.9"}, []string{crossplaneRepo + ":v2.0.0"})},
		"another project's workload": {confirmedCrossplane(), plainWorkload("Deployment", []string{"ghcr.io/kedacore/keda:2.16.0"}, nil)},
	}
	for name, docs := range tests {
		t.Run(name, func(t *testing.T) {
			got := detectVersions(docs, []string{"crossplane"}, fakeCharts{}, now)["crossplane"]
			if got.Version != "1.20.0" || got.Conflict {
				t.Fatalf("got %+v, want 1.20.0", got)
			}
		})
	}
}

// A sidecar that carries the same tag as the confirmed container links its
// repository to the project. Another workload of that repository at another
// tag then only makes scan ask: no version is detected, never a verdict.
func TestDetectSidecarRepositoryOnlyAsks(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	docs := []intake.Document{
		podWorkload(appLabels("crossplane", "1.20.0"), nil, []string{crossplaneRepo + ":v1.20.0", "quay.io/example/side:v1.20.0"}, nil),
		plainWorkload("Deployment", []string{"quay.io/example/side:v3.0.0"}, nil),
	}
	got := detectVersions(docs, []string{"crossplane"}, fakeCharts{}, now)["crossplane"]
	if got.Version != "" || !got.Conflict {
		t.Fatalf("got %+v, want a conflict and no version", got)
	}
}

// A mirror the image table does not know, beside a recognised container, is
// not looked at: scan does not guess from names. The limit is in scan.md.
func TestDetectMirrorBesideRecognisedImageIsNotLookedAt(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	docs := []intake.Document{podWorkload(appLabels("keda", "2.17.0"), nil, []string{"ghcr.io/kedacore/keda:2.17.0", "mirror.local/keda:2.16.0"}, nil)}
	got := detectVersions(docs, []string{"keda"}, fakeCharts{}, now)["keda"]
	if got.Version != "2.17.0" || got.Conflict {
		t.Fatalf("got %+v, want 2.17.0", got)
	}
}

// A row that has expired is no evidence, and path (b) does not take over.
func TestDetectExpiredImageRowIsNoEvidence(t *testing.T) {
	expired := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	docs := []intake.Document{podWorkload(appLabels("keda", "2.17.0"), nil, []string{"ghcr.io/kedacore/keda:2.17.0"}, nil)}
	got := detectVersions(docs, []string{"keda"}, fakeCharts{}, expired)["keda"]
	if got.Version != "" || got.Conflict {
		t.Fatalf("got %+v, want no version and no conflict", got)
	}
	fresh := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	if got := detectVersions(docs, []string{"keda"}, fakeCharts{}, fresh)["keda"]; got.Version != "2.17.0" {
		t.Fatalf("control at a valid date: %+v", got)
	}
}

// A label no image confirms is not silent: a note names the label's version
// and says the container images do not confirm it.
func TestDetectUnconfirmedLabelIsExplained(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	tests := map[string]struct {
		slug string
		docs []intake.Document
		want string
	}{
		"app label, no container":    {"argo-cd", []intake.Document{podWorkload(appLabels("argo-cd", "2.12.0"), nil, nil, nil)}, "2.12.0"},
		"app label, digest only":     {"argo-cd", []intake.Document{podWorkload(appLabels("argo-cd", "2.12.0"), nil, []string{"quay.io/example/argocd" + digestSuffix}, nil)}, "2.12.0"},
		"chart label, unknown image": {"keda", []intake.Document{podWorkload(chartLabels("keda-2.17.0"), nil, []string{"example.com/other/keda:2.17.0"}, nil)}, "2.17.0"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			effective := scanconfig.Effective{Target: map[string]scanconfig.Value[string]{test.slug: {Value: "9.9.9", Set: true, Source: scanconfig.FromFlag}}}
			report := &scanreport.Report{}
			if err := detectCurrent(&effective, nil, test.docs, now, report, func() (chartLookup, error) { return fakeCharts{}, nil }, false); err != nil {
				t.Fatal(err)
			}
			notes := strings.Join(report.Notes, "\n")
			if !strings.Contains(notes, test.want) || !strings.Contains(notes, "do not confirm") || !strings.Contains(notes, "--from "+test.slug+"=VERSION") {
				t.Fatalf("notes = %q", notes)
			}
			if _, ok := effective.Current[test.slug]; ok {
				t.Fatal("a version was detected")
			}
		})
	}
	t.Run("an unusable label says nothing extra", func(t *testing.T) {
		effective := scanconfig.Effective{Target: map[string]scanconfig.Value[string]{"argo-cd": {Value: "9.9.9", Set: true, Source: scanconfig.FromFlag}}}
		report := &scanreport.Report{}
		docs := []intake.Document{podWorkload(appLabels("argo-cd", "latest"), nil, nil, nil)}
		if err := detectCurrent(&effective, nil, docs, now, report, func() (chartLookup, error) { return fakeCharts{}, nil }, false); err != nil {
			t.Fatal(err)
		}
		if len(report.Notes) != 0 {
			t.Fatalf("notes = %v", report.Notes)
		}
	})
}

// crossplaneOtherWorkload is the label-older-than-image manifest with its
// Deployment confirmed (image v1.20.0) and a second Deployment, without any
// label, that already runs the 2.0.0 image of the same repository.
func crossplaneOtherWorkloadScan(t *testing.T, kind string) Result {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "label-older-than-image-crossplane.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	manifest := strings.Replace(string(raw), "crossplane:v2.0.0", "crossplane:v1.20.0", 1)
	other := "---\napiVersion: apps/v1\nkind: " + kind + "\nmetadata:\n  name: crossplane-rbac-manager\n  namespace: crossplane-system\nspec:\n  selector:\n    matchLabels:\n      app: rbac\n  template:\n    metadata:\n      labels:\n        app: rbac\n    spec:\n      containers:\n      - name: rbac\n        image: xpkg.crossplane.io/crossplane/crossplane:v2.0.0\n"
	_, paths := files(t, map[string]string{"crossplane.yaml": manifest + other})
	return mustScan(t, newKnowledge(t, knowledgeOptions{}), append(append([]string{}, paths...), "--now", testNow, "--to", "crossplane=2.0.1")...)
}

// A workload without a version label that runs the newer image of the same
// repository must stop scan from judging the label's old version.
func TestScanUnlabelledWorkloadOfNewerImageIsNotBlocked(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet"} {
		result := crossplaneOtherWorkloadScan(t, kind)
		report := result.Report
		if result.Exit == 10 || report.Verdict == scanreport.VerdictBlocked || report.Verdict == scanreport.VerdictPass || len(report.Findings) != 0 {
			t.Fatalf("%s: exit %d verdict %s findings %d gaps %v", kind, result.Exit, report.Verdict, len(report.Findings), gapReasons(report))
		}
		conflict := false
		for _, gap := range report.Gaps {
			conflict = conflict || (gap.Component == "crossplane" && gap.Reason == scanreport.ReasonVersionConflict)
		}
		notes := strings.Join(report.Notes, "\n")
		if !conflict || !strings.Contains(notes, "1.20.0") || !strings.Contains(notes, "2.0.0") {
			t.Fatalf("%s: gaps %v notes %q", kind, gapReasons(report), notes)
		}
	}
}
