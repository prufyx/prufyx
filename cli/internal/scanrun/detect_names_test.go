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

var namesNow = time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)

// notesOf runs detection for one project and returns the version it set (or
// "") and the notes it wrote.
func notesOf(t *testing.T, slug string, docs []intake.Document, now time.Time) (string, string) {
	t.Helper()
	effective := scanconfig.Effective{Target: map[string]scanconfig.Value[string]{slug: {Value: "9.9.9", Set: true, Source: scanconfig.FromFlag}}}
	report := &scanreport.Report{}
	if err := detectCurrent(&effective, nil, docs, now, report, func() (chartLookup, error) { return fakeCharts{}, nil }, false); err != nil {
		t.Fatal(err)
	}
	return effective.Current[slug].Value, strings.Join(report.Notes, "\n")
}

// anyKind is a document of any kind whose spec is given.
func anyKind(apiVersion, kind string, spec map[string]any) intake.Document {
	return intake.Document{APIVersion: apiVersion, Kind: kind, Name: "other", Value: map[string]any{"spec": spec}}
}

func containersOf(images ...string) []any {
	var out []any
	for i, image := range images {
		out = append(out, map[string]any{"name": "c" + string(rune('a'+i)), "image": image})
	}
	return out
}

func templateSpec(images ...string) map[string]any {
	return map[string]any{"template": map[string]any{"spec": map[string]any{"containers": containersOf(images...)}}}
}

// 1. A name label of a project the image table has rows for is confirmed by a
// recognised image only. Another product with the same name and a mirror are
// asked about, never taken.
func TestDetectProjectWithRowsNeedsARecognisedImage(t *testing.T) {
	tests := map[string]struct {
		slug, version, image string
	}{
		"another product with the same name": {"dragonfly", "1.15.0", "ghcr.io/dragonflydb/dragonfly:v1.15.0"},
		"a mirror of the project":            {"keda", "2.17.0", "mirror.local/kedacore/keda:2.17.0"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			docs := []intake.Document{podWorkload(appLabels(test.slug, test.version), nil, []string{test.image}, nil)}
			got := detectVersions(docs, []string{test.slug}, fakeCharts{}, namesNow)[test.slug]
			if got.Version != "" || got.Conflict {
				t.Fatalf("got %+v, want no version and no conflict", got)
			}
			version, notes := notesOf(t, test.slug, docs, namesNow)
			if version != "" || !strings.Contains(notes, test.version) || !strings.Contains(notes, "do not confirm") || !strings.Contains(notes, "--from "+test.slug+"=VERSION") {
				t.Fatalf("version %q notes %q", version, notes)
			}
		})
	}
	t.Run("a recognised image still confirms", func(t *testing.T) {
		docs := []intake.Document{podWorkload(appLabels("alertmanager", "0.27.0"), nil, []string{"quay.io/prometheus/alertmanager:v0.27.0"}, nil)}
		if got := detectVersions(docs, []string{"alertmanager"}, fakeCharts{}, namesNow)["alertmanager"]; got.Version != "0.27.0" {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("a project without rows keeps the tag path", func(t *testing.T) {
		docs := []intake.Document{confirmedCrossplane()}
		if got := detectVersions(docs, []string{"crossplane"}, fakeCharts{}, namesNow)["crossplane"]; got.Version != "1.20.0" {
			t.Fatalf("got %+v", got)
		}
	})
}

// 2. After a confirmed label, an image of the project at another version is
// found whatever its spelling, its row's state or its mirror.
func TestDetectOtherWorkloadSpellingsAndMirrors(t *testing.T) {
	confirmed := podWorkload(appLabels("alertmanager", "0.27.0"), nil, []string{"quay.io/prometheus/alertmanager:v0.27.0"}, nil)
	conflicting := map[string]string{
		"upper case host":      "Quay.io/prometheus/alertmanager:v0.20.0",
		"explicit https port":  "quay.io:443/prometheus/alertmanager:v0.20.0",
		"explicit http port":   "quay.io:80/prometheus/alertmanager:v0.20.0",
		"mirror, two segments": "reg.corp/prometheus/alertmanager:v0.20.0",
		"mirror with a port":   "registry.local:5000/prometheus/alertmanager:v0.20.0",
		"docker hub listing":   "docker.io/prom/alertmanager:v0.20.0",
		"mirror of the other":  "reg.corp/prom/alertmanager:v0.20.0",
	}
	for name, image := range conflicting {
		t.Run(name, func(t *testing.T) {
			docs := []intake.Document{confirmed, plainWorkload("Deployment", []string{image}, nil)}
			got := detectVersions(docs, []string{"alertmanager"}, fakeCharts{}, namesNow)["alertmanager"]
			if got.Version != "" || !got.Conflict {
				t.Fatalf("got %+v, want a conflict and no version", got)
			}
		})
	}
	t.Run("same version in another spelling is no conflict", func(t *testing.T) {
		docs := []intake.Document{confirmed, plainWorkload("Deployment", []string{"Quay.io:443/prometheus/alertmanager:v0.27.0"}, nil)}
		if got := detectVersions(docs, []string{"alertmanager"}, fakeCharts{}, namesNow)["alertmanager"]; got.Version != "0.27.0" || got.Conflict {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("a row that has expired still names the project", func(t *testing.T) {
		expired := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
		docs := []intake.Document{plainWorkload("Deployment", []string{"ghcr.io/kedacore/keda:2.16.0"}, nil)}
		got := otherWorkloadImages(docs, "keda", "2.17.0", nil, expired)
		if len(got) != 1 || got[0].Image != "2.16.0" {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("an image without a readable version on a mirror asks", func(t *testing.T) {
		docs := []intake.Document{confirmed, plainWorkload("Deployment", []string{"reg.corp/prometheus/alertmanager:latest"}, nil)}
		got := detectVersions(docs, []string{"alertmanager"}, fakeCharts{}, namesNow)["alertmanager"]
		if got.Version != "" || !got.Conflict {
			t.Fatalf("got %+v", got)
		}
	})
}

// Ordinary installations stay detected: a sidecar or an operator of another
// project is never a conflict, also not through the two-segment rule.
func TestDetectOrdinaryInstallationsStayDetected(t *testing.T) {
	tests := map[string]struct {
		slug    string
		version string
		docs    []intake.Document
	}{
		"listed project with sidecars of other projects": {"alertmanager", "0.27.0", []intake.Document{
			podWorkload(appLabels("alertmanager", "0.27.0"), nil, []string{"quay.io/prometheus/alertmanager:v0.27.0", "quay.io/prometheus/node-exporter:v1.0.0", "quay.io/oauth2-proxy/oauth2-proxy:v7.0.0"}, nil),
			plainWorkload("DaemonSet", []string{"quay.io/prometheus/node-exporter:v1.8.0"}, nil),
			plainWorkload("Deployment", []string{"reg.corp/prometheus/node-exporter:v1.8.0"}, nil),
		}},
		"listed project, operator of the same organisation": {"keda", "2.17.0", []intake.Document{
			podWorkload(appLabels("keda", "2.17.0"), nil, []string{"ghcr.io/kedacore/keda:2.17.0"}, nil),
			plainWorkload("Deployment", []string{"ghcr.io/kedacore/keda-operator:9.9.9", "ghcr.io/kedacore/keda-metrics-apiserver:9.9.9"}, nil),
		}},
		"project without rows": {"crossplane", "1.20.0", []intake.Document{
			confirmedCrossplane(),
			plainWorkload("Deployment", []string{"quay.io/example/other:v9.9.9", "ghcr.io/kedacore/keda:2.16.0"}, nil),
			plainWorkload("Deployment", []string{"xpkg.crossplane.io/crossplane/crossplane-rbac:v9.9.9"}, nil),
		}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			got := detectVersions(test.docs, []string{test.slug}, fakeCharts{}, namesNow)[test.slug]
			if got.Version != test.version || got.Conflict {
				t.Fatalf("got %+v, want %s", got, test.version)
			}
		})
	}
}

// 3. Workloads of any kind are compared, not only the ones whose labels are
// read; init containers and other fields are not.
func TestDetectOtherKindsAreCompared(t *testing.T) {
	other := crossplaneRepo + ":v2.0.0"
	conflicting := map[string]intake.Document{
		"Argo Rollout":                    anyKind("argoproj.io/v1alpha1", "Rollout", templateSpec(other)),
		"ReplicationController":           anyKind("v1", "ReplicationController", templateSpec(other)),
		"extensions Deployment":           anyKind("extensions/v1beta1", "Deployment", templateSpec(other)),
		"Knative Service":                 anyKind("serving.knative.dev/v1", "Service", templateSpec(other)),
		"custom resource with spec.image": anyKind("example.com/v1", "Thing", map[string]any{"image": other}),
		"CronJob":                         anyKind("batch/v1", "CronJob", map[string]any{"jobTemplate": map[string]any{"spec": templateSpec(other)}}),
		"Pod":                             anyKind("v1", "Pod", map[string]any{"containers": containersOf(other)}),
	}
	for name, document := range conflicting {
		t.Run(name, func(t *testing.T) {
			docs := []intake.Document{confirmedCrossplane(), document}
			got := detectVersions(docs, []string{"crossplane"}, fakeCharts{}, namesNow)["crossplane"]
			if got.Version != "" || !got.Conflict {
				t.Fatalf("got %+v, want a conflict and no version", got)
			}
		})
	}
	ignored := map[string]intake.Document{
		"init containers only": anyKind("argoproj.io/v1alpha1", "Rollout", map[string]any{"template": map[string]any{"spec": map[string]any{"initContainers": containersOf(other)}}}),
		"another field":        anyKind("example.com/v1", "Thing", map[string]any{"sidecarImage": other, "images": []any{other}}),
		"a non-string image":   anyKind("example.com/v1", "Thing", map[string]any{"image": map[string]any{"repository": crossplaneRepo, "tag": "v2.0.0"}}),
	}
	for name, document := range ignored {
		t.Run("ignored: "+name, func(t *testing.T) {
			docs := []intake.Document{confirmedCrossplane(), document}
			got := detectVersions(docs, []string{"crossplane"}, fakeCharts{}, namesNow)["crossplane"]
			if got.Version != "1.20.0" || got.Conflict {
				t.Fatalf("got %+v", got)
			}
		})
	}
	t.Run("labels of other kinds are still not read", func(t *testing.T) {
		document := anyKind("argoproj.io/v1alpha1", "Rollout", templateSpec(crossplaneRepo+":v1.20.0"))
		document.Value["metadata"] = map[string]any{"labels": appLabels("crossplane", "1.20.0")}
		if got, present := detectVersions([]intake.Document{document}, []string{"crossplane"}, fakeCharts{}, namesNow)["crossplane"]; present {
			t.Fatalf("got %+v", got)
		}
	})
}

// 4. The note for an image without a readable version, a registry host with a
// port, and a List wrapper.
func TestDetectOtherImageNotesAndShapes(t *testing.T) {
	t.Run("text of the unreadable note", func(t *testing.T) {
		docs := []intake.Document{confirmedCrossplane(), plainWorkload("Deployment", []string{crossplaneRepo + ":latest"}, nil)}
		version, notes := notesOf(t, "crossplane", docs, namesNow)
		for _, want := range []string{"1.20.0", crossplaneRepo, "no readable version", "--from crossplane=VERSION"} {
			if !strings.Contains(notes, want) {
				t.Fatalf("notes %q lack %q", notes, want)
			}
		}
		if version != "" {
			t.Fatalf("version %q", version)
		}
	})
	t.Run("text of the other-version note", func(t *testing.T) {
		docs := []intake.Document{confirmedCrossplane(), plainWorkload("Deployment", []string{crossplaneRepo + ":v2.0.0"}, nil)}
		_, notes := notesOf(t, "crossplane", docs, namesNow)
		for _, want := range []string{"1.20.0", "2.0.0", crossplaneRepo, "another workload", "--from crossplane=VERSION"} {
			if !strings.Contains(notes, want) {
				t.Fatalf("notes %q lack %q", notes, want)
			}
		}
	})
	t.Run("registry host with a port", func(t *testing.T) {
		const repo = "registry.local:5000/example/argocd"
		docs := []intake.Document{
			podWorkload(appLabels("argo-cd", "2.12.0"), nil, []string{repo + ":2.12.0"}, nil),
			plainWorkload("Deployment", []string{repo + ":2.13.0"}, nil),
		}
		got := detectVersions(docs, []string{"argo-cd"}, fakeCharts{}, namesNow)["argo-cd"]
		if got.Version != "" || !got.Conflict {
			t.Fatalf("got %+v", got)
		}
	})
}

// A List wrapper: its items are documents, so an item that runs the newer
// image stops scan from judging the label's old version.
func TestScanListWrapperItemIsCompared(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("testdata", "label-older-than-image-crossplane.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	manifest := strings.Replace(string(raw), "crossplane:v2.0.0", "crossplane:v1.20.0", 1)
	list := "---\napiVersion: v1\nkind: List\nitems:\n- apiVersion: apps/v1\n  kind: Deployment\n  metadata:\n    name: rbac\n    namespace: crossplane-system\n  spec:\n    selector:\n      matchLabels:\n        app: rbac\n    template:\n      metadata:\n        labels:\n          app: rbac\n      spec:\n        containers:\n        - name: rbac\n          image: xpkg.crossplane.io/crossplane/crossplane:v2.0.0\n"
	_, paths := files(t, map[string]string{"crossplane.yaml": manifest + list})
	result := mustScan(t, newKnowledge(t, knowledgeOptions{}), append(append([]string{}, paths...), "--now", testNow, "--to", "crossplane=2.0.1")...)
	report := result.Report
	if result.Exit == 10 || report.Verdict == scanreport.VerdictBlocked || len(report.Findings) != 0 {
		t.Fatalf("exit %d verdict %s gaps %v", result.Exit, report.Verdict, gapReasons(report))
	}
	conflict := false
	for _, reason := range gapReasons(report) {
		if reason == "VERSION_CONFLICT" {
			conflict = true
		}
	}
	notes := strings.Join(report.Notes, "\n")
	if !conflict || !strings.Contains(notes, "1.20.0") || !strings.Contains(notes, "2.0.0") {
		t.Fatalf("gaps %v notes %q: want VERSION_CONFLICT and a note naming 1.20.0 and 2.0.0", gapReasons(report), notes)
	}
}

// With a long image name the length bound may cut the image name only: the
// action, the label version and the image version stay.
func TestDetectOtherImageNotesLongRepository(t *testing.T) {
	t.Parallel()
	repo := "registry.example.com/" + strings.Repeat("a", 99)
	if len(repo) < 120 {
		t.Fatalf("repository has %d characters", len(repo))
	}
	t.Run("other version", func(t *testing.T) {
		text := scanreport.Text(scanreport.NoteVersionOtherImage, "crossplane", "1.20.0", repo, "2.0.0")
		for _, want := range []string{"--from crossplane=VERSION", "give 1.20.0", "runs version 2.0.0 of the image registry.example.com/"} {
			if !strings.Contains(text, want) {
				t.Fatalf("note %q lacks %q", text, want)
			}
		}
	})
	t.Run("no readable version", func(t *testing.T) {
		text := scanreport.Text(scanreport.NoteVersionOtherImageUnreadable, "crossplane", "1.20.0", repo)
		for _, want := range []string{"--from crossplane=VERSION", "give 1.20.0", "no readable version (digest, latest or no tag): registry.example.com/"} {
			if !strings.Contains(text, want) {
				t.Fatalf("note %q lacks %q", text, want)
			}
		}
	})
}
