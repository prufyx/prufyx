// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A helm.sh/chart label of a known chart that the chart-to-app table cannot
// translate says nothing: it neither confirms nor contradicts a version. A
// label that is translated is still judged, and so is every other signal.
func TestDetectUntranslatedChartLabelSaysNothing(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	kedaImage := func(tag string) []string { return []string{"ghcr.io/kedacore/keda:" + tag} }
	tests := []struct {
		name     string
		docs     []intake.Document
		version  string
		present  bool
		conflict bool
	}{
		{name: "untranslated chart label alone", docs: []intake.Document{podWorkload(chartLabels("keda-9.9.9"), nil, kedaImage("2.17.0"), nil)}},
		{name: "app label beside an untranslated chart label of the same workload", docs: []intake.Document{podWorkload(map[string]any{labelHelmChart: "keda-9.9.9", labelAppName: "keda", labelAppVersion: "2.17.0"}, nil, kedaImage("2.17.0"), nil)}, version: "2.17.0", present: true},
		{name: "app label beside an untranslated chart label of another workload", docs: []intake.Document{
			podWorkload(appLabels("keda", "2.17.0"), nil, kedaImage("2.17.0"), nil),
			podWorkload(chartLabels("keda-9.9.9"), nil, kedaImage("2.17.0"), nil),
		}, version: "2.17.0", present: true},
		{name: "two chart labels, one translated and one not", docs: []intake.Document{
			podWorkload(chartLabels("keda-2.17.0"), nil, kedaImage("2.17.0"), nil),
			podWorkload(chartLabels("keda-9.9.9"), nil, kedaImage("2.17.0"), nil),
		}, version: "2.17.0", present: true},
		{name: "translated chart label that the image contradicts", docs: []intake.Document{
			podWorkload(chartLabels("keda-2.17.0"), nil, kedaImage("2.16.0"), nil),
			podWorkload(chartLabels("keda-9.9.9"), nil, kedaImage("2.16.0"), nil),
		}, present: true, conflict: true},
		{name: "app label that the image contradicts, beside an untranslated chart label", docs: []intake.Document{
			podWorkload(map[string]any{labelHelmChart: "keda-9.9.9", labelAppName: "keda", labelAppVersion: "2.17.0"}, nil, kedaImage("2.16.0"), nil),
		}, present: true, conflict: true},
		{name: "two app label versions beside an untranslated chart label", docs: []intake.Document{
			podWorkload(appLabels("keda", "2.17.0"), nil, kedaImage("2.17.0"), nil),
			podWorkload(appLabels("keda", "2.16.0"), nil, kedaImage("2.16.0"), nil),
			podWorkload(chartLabels("keda-9.9.9"), nil, kedaImage("2.17.0"), nil),
		}, present: true, conflict: true},
		{name: "unusable app label stays unusable beside an untranslated chart label", docs: []intake.Document{
			podWorkload(appLabels("keda", "latest"), nil, kedaImage("2.17.0"), nil),
			podWorkload(chartLabels("keda-9.9.9"), nil, kedaImage("2.17.0"), nil),
		}, present: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, present := detectVersions(test.docs, []string{"keda"}, fakeCharts{}, now)["keda"]
			if present != test.present || got.Version != test.version || got.Conflict != test.conflict {
				t.Fatalf("present %v version %q conflict %v, want %v %q %v (%+v)", present, got.Version, got.Conflict, test.present, test.version, test.conflict, got)
			}
		})
	}
}

// externalSecretsManifest is an ordinary installation of external-secrets:
// the chart label, the app labels and the image all say 2.15.0.
func externalSecretsManifest(imageTag string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: external-secrets
  namespace: external-secrets
  labels:
    helm.sh/chart: external-secrets-2.15.0
    app.kubernetes.io/name: external-secrets
    app.kubernetes.io/version: v2.15.0
spec:
  selector:
    matchLabels: {app.kubernetes.io/name: external-secrets}
  template:
    metadata:
      labels:
        helm.sh/chart: external-secrets-2.15.0
        app.kubernetes.io/name: external-secrets
        app.kubernetes.io/version: v2.15.0
    spec:
      containers:
        - name: external-secrets
          image: ghcr.io/external-secrets/external-secrets:` + imageTag + `
`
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
