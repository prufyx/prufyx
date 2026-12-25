// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// chartCRDScan runs a scan of one chart declaration over the embedded knowledge.
func chartCRDScan(t *testing.T, component, chart, from, to string) Result {
	t.Helper()
	dir := helmDir(t, map[string]string{})
	call := []string{filepath.Join(dir, "manifest.yaml"), "--now", testNow, "--to", component + "=" + to}
	if from != "" {
		call = append(call, "--from", component+"="+from)
	}
	if chart != "" {
		call = append(call, "--chart", component+"="+chart)
	}
	return mustScan(t, embeddedKnowledge(t), call...)
}

// chartCRDText is every gap about CustomResourceDefinitions, detail and action.
func chartCRDText(report scanreport.Report) string {
	var out []string
	for _, gap := range report.Gaps {
		if strings.Contains(gap.Detail, "CustomResourceDefinition") {
			out = append(out, gap.Detail+" || "+gap.Action)
		}
	}
	return strings.Join(out, "\n")
}

// A chart step whose definitions change is named, with the command that
// applies them, and the answer stays UNKNOWN with no pass and no finding.
func TestScanNamesChartCRDStep(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		component, chart, from, to string
		want                       []string
	}{
		"traefik": {"traefik", "traefik", "39.0.9", "43.4.0", []string{
			"does not apply", "helm show crds traefik --repo https://traefik.github.io/charts --version 43.4.0 | kubectl apply --server-side -f -",
			"gateway-api", "v1.7.0/standard-install.yaml",
		}},
		"traefik with its source": {"traefik", "traefik@https://traefik.github.io/charts/", "39.0.9", "43.4.0", []string{"does not apply"}},
		"kube-prometheus-stack": {"prometheus-operator", "kube-prometheus-stack", "92.22.0", "93.0.0", []string{
			"does not apply", "helm show crds kube-prometheus-stack --repo https://prometheus-community.github.io/helm-charts --version 93.0.0",
		}},
	} {
		result := chartCRDScan(t, tc.component, tc.chart, tc.from, tc.to)
		text := chartCRDText(result.Report)
		for _, want := range tc.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q in:\n%s", name, want, text)
			}
		}
		if result.Exit != scanreport.ExitUnknown || len(result.Report.Passes) != 0 || len(result.Report.Findings) != 0 {
			t.Errorf("%s: exit %d, %d passes, %d findings", name, result.Exit, len(result.Report.Passes), len(result.Report.Findings))
		}
	}
}

// A step the recorded definitions cannot answer says so; it is never silent.
func TestScanChartCRDStepNotCompared(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ chart, from, to string }{
		"version not recorded": {"traefik", "39.0.9", "999.0.0"},
		"old not recorded":     {"traefik", "1.0.0", "43.4.0"},
		"other repository":     {"traefik@https://charts.example.com", "39.0.9", "43.4.0"},
		"downgrade":            {"traefik", "43.4.0", "39.0.9"},
		"no current version":   {"traefik", "", "43.4.0"},
	} {
		text := chartCRDText(chartCRDScan(t, "traefik", tc.chart, tc.from, tc.to).Report)
		if !strings.Contains(text, "not compared") || strings.Contains(text, "apply --server-side") {
			t.Errorf("%s:\n%s", name, text)
		}
	}
}

// Nothing is said about definitions without a chart step of a recorded chart.
func TestScanChartCRDStepSilent(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ chart, from, to string }{
		"application versions": {"", "39.0.9", "43.4.0"},
		"same version":         {"traefik", "43.4.0", "43.4.0"},
		"another chart":        {"traefik-crds", "39.0.9", "43.4.0"},
	} {
		if text := chartCRDText(chartCRDScan(t, "traefik", tc.chart, tc.from, tc.to).Report); text != "" {
			t.Errorf("%s:\n%s", name, text)
		}
	}
}
