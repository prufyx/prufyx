// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// An untranslated helm.sh/chart label (a chart label of a known chart that the
// chart-to-app table cannot translate) never confirms a version. It is silent
// only when the same label value also sits on a workload in which a signal was
// confirmed by its image; every other one is an unusable signal. The answer
// does not depend on the order of the documents.
func TestDetectUntranslatedChartLabel(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	const (
		keda      = "ghcr.io/kedacore/keda:2.17.0"
		unknown   = "example.com/other/side:1.0.0"
		untransl  = "keda-9.9.9"
		untranslB = "keda-9.9.8"
	)
	// kedaMain is the main workload of an installation: its app label is
	// confirmed by the image of the project; chart is the chart label it
	// carries ("" for none).
	kedaMain := func(chart string) intake.Document {
		labels := appLabels("keda", "2.17.0")
		if chart != "" {
			labels[labelHelmChart] = chart
		}
		return podWorkload(labels, nil, []string{keda}, nil)
	}
	// side is another workload of the installation: another name label, the
	// chart label of the installation, an image the table does not know.
	side := func(name, chart string) intake.Document {
		labels := map[string]any{labelAppName: name}
		if chart != "" {
			labels[labelHelmChart] = chart
		}
		return podWorkload(labels, nil, []string{unknown}, nil)
	}
	argoMain := func(chart string) intake.Document {
		labels := appLabels("argo-cd", "2.12.0")
		labels[labelHelmChart] = chart
		return podWorkload(labels, nil, []string{argoImage("2.12.0")}, nil)
	}
	tests := []struct {
		name     string
		slug     string
		docs     []intake.Document
		version  string
		present  bool
		conflict bool
	}{
		// (a) The installation as it ships: the main workload is confirmed and
		// the webhook and the cert controller carry its chart label.
		{name: "other workloads carry the chart label of the confirmed one", slug: "keda", docs: []intake.Document{kedaMain(untransl), side("keda-webhook", untransl), side("keda-cert-controller", untransl)}, version: "2.17.0", present: true},
		// (b) A bundled component with the same chart label.
		{name: "bundled redis with the same chart label", slug: "argo-cd", docs: []intake.Document{argoMain("argo-cd-9.9.9"), podWorkload(chartLabels("argo-cd-9.9.9"), nil, []string{"docker.io/library/redis:7.0.0"}, nil)}, version: "2.12.0", present: true},
		// (c) Another untranslated chart version on a workload no confirmed
		// workload carries.
		{name: "another untranslated chart version", slug: "keda", docs: []intake.Document{kedaMain(untransl), side("keda-webhook", untranslB)}, present: true, conflict: true},
		{name: "one untranslated value carried by the confirmed workload, another not", slug: "keda", docs: []intake.Document{kedaMain(untransl), side("keda-webhook", untransl), side("keda-other", untranslB)}, present: true, conflict: true},
		// (e) Alone it is unusable: nothing is detected, nothing is a conflict.
		{name: "alone", slug: "argo-cd", docs: []intake.Document{workload(chartLabels("argo-cd-9.9.9"), nil)}, present: true},
		{name: "alone beside an image of the project", slug: "keda", docs: []intake.Document{podWorkload(chartLabels(untransl), nil, []string{keda}, nil)}, present: true},
		// (f) The confirmed workload carries no chart label.
		{name: "confirmed workload without a chart label", slug: "keda", docs: []intake.Document{kedaMain(""), side("keda-webhook", untransl)}, present: true, conflict: true},
		// The second installation of the design: confirmed at 2.12.0, and a
		// workload with only an untranslated chart label and an unknown image.
		{name: "second installation with only a chart label", slug: "argo-cd", docs: []intake.Document{imaged(workload(appLabels("argo-cd", "2.12.0"), nil), argoImage("2.12.0")), workload(chartLabels("argo-cd-9.9.9"), nil)}, present: true, conflict: true},
		// A translated chart label is judged; a confirmed translated label does
		// not make another value silent.
		{name: "translated chart label the image contradicts", slug: "keda", docs: []intake.Document{podWorkload(chartLabels("keda-2.17.0"), nil, []string{"ghcr.io/kedacore/keda:2.16.0"}, nil), side("keda-webhook", untransl)}, present: true, conflict: true},
		{name: "translated chart label confirmed, untranslated value elsewhere", slug: "keda", docs: []intake.Document{podWorkload(chartLabels("keda-2.17.0"), nil, []string{keda}, nil), side("keda-webhook", untransl)}, present: true, conflict: true},
		// The comparison of the image of another workload is unchanged.
		{name: "image of another version in a workload with the chart label", slug: "keda", docs: []intake.Document{kedaMain(untransl), podWorkload(chartLabels(untransl), nil, []string{"ghcr.io/kedacore/keda:2.16.0"}, nil)}, present: true, conflict: true},
	}
	for _, test := range tests {
		for _, reversed := range []bool{false, true} {
			docs := slices.Clone(test.docs)
			if reversed {
				slices.Reverse(docs)
			}
			name := test.name
			if reversed {
				name += ", reversed"
			}
			t.Run(name, func(t *testing.T) {
				got, present := detectVersions(docs, []string{test.slug}, fakeCharts{}, now)[test.slug]
				if present != test.present || got.Version != test.version || got.Conflict != test.conflict {
					t.Fatalf("present %v version %q conflict %v, want %v %q %v (%+v)", present, got.Version, got.Conflict, test.present, test.version, test.conflict, got)
				}
			})
		}
	}
}

// externalSecretsManifest is an ordinary installation of external-secrets: the
// chart label, the app labels and the image of the main workload say 2.15.0,
// and the webhook and the cert controller carry the same chart label under
// their own name labels.
func externalSecretsManifest(imageTag string) string {
	workload := func(name string) string {
		return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: ` + name + `
  namespace: external-secrets
  labels:
    helm.sh/chart: external-secrets-2.15.0
    app.kubernetes.io/name: ` + name + `
    app.kubernetes.io/version: v2.15.0
spec:
  selector:
    matchLabels: {app.kubernetes.io/name: ` + name + `}
  template:
    metadata:
      labels:
        helm.sh/chart: external-secrets-2.15.0
        app.kubernetes.io/name: ` + name + `
        app.kubernetes.io/version: v2.15.0
    spec:
      containers:
        - name: ` + name + `
          image: ghcr.io/external-secrets/external-secrets:` + imageTag + `
`
	}
	return workload("external-secrets") + "---\n" + workload("external-secrets-webhook") + "---\n" + workload("external-secrets-cert-controller")
}

func hasConflictGap(report scanreport.Report, slug string) bool {
	for _, gap := range report.Gaps {
		if gap.Component == slug && gap.Reason == scanreport.ReasonVersionConflict {
			return true
		}
	}
	return false
}

// An ordinary external-secrets installation is not a version conflict.
func TestScanOrdinaryInstallationHasNoVersionConflict(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{})
	_, paths := files(t, map[string]string{"es.yaml": externalSecretsManifest("v2.15.0")})
	result := mustScan(t, knowledge, append(append([]string{}, paths...), "--now", testNow, "--to", "external-secrets=3.0.0")...)
	if hasConflictGap(result.Report, "external-secrets") {
		t.Fatalf("an ordinary installation is a VERSION_CONFLICT: %v notes %v", gapReasons(result.Report), result.Report.Notes)
	}
	current := ""
	for _, component := range result.Report.Inventory {
		if component.Name == "external-secrets" {
			current = component.Current
		}
	}
	if current != "2.15.0" {
		t.Fatalf("detected version %q, want 2.15.0; notes %v", current, result.Report.Notes)
	}
	if result.Report.Verdict == scanreport.VerdictPass {
		t.Fatal("PASS")
	}
	out, err := scanreport.Render(result.Report, "human", scanreport.RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("=== external-secrets, ordinary installation (exit %d)\n%s", result.Exit, out)
}

// The conflict of the base change stays: an image of another version still
// contradicts the label.
func TestScanImageOfAnotherVersionStillConflicts(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{})
	_, paths := files(t, map[string]string{"es.yaml": externalSecretsManifest("v2.16.0")})
	result := mustScan(t, knowledge, append(append([]string{}, paths...), "--now", testNow, "--to", "external-secrets=3.0.0")...)
	if !hasConflictGap(result.Report, "external-secrets") {
		t.Fatalf("no VERSION_CONFLICT: %v", gapReasons(result.Report))
	}
	for _, component := range result.Report.Inventory {
		if component.Name == "external-secrets" && component.Current != "" {
			t.Fatalf("a version %q was taken against the image", component.Current)
		}
	}
	if !strings.Contains(strings.Join(result.Report.Notes, "\n"), "2.16.0") {
		t.Fatalf("notes %v", result.Report.Notes)
	}
}
