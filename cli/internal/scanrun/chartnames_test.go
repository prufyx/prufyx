// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The stubs below are test data with the shape of the chart contents table,
// not upstream records.
const (
	stubStackRepo   = "https://prometheus-community.github.io/helm-charts"
	stubTraefikRepo = "https://traefik.github.io/charts"
)

type stubCharts map[string]map[string]map[string][]chartidentity.ChartComponent

func (s stubCharts) Repositories(chart string) []string {
	var out []string
	for _, repo := range []string{"https://charts.example.test", stubStackRepo, stubTraefikRepo} {
		if _, ok := s[repo][chart]; ok {
			out = append(out, repo)
		}
	}
	return out
}

func (s stubCharts) Components(repo, chart, version string) ([]chartidentity.ChartComponent, bool) {
	components, ok := s[repo][chart][version]
	return components, ok
}

func stubContents() stubCharts {
	stack := []chartidentity.ChartComponent{
		{Name: "prometheus-operator"},
		{Name: "prometheus", Condition: "prometheus.enabled"},
		{Name: "alertmanager", Condition: "alertmanager.enabled"},
		{Name: "grafana", Condition: "grafana.enabled"},
		{Name: "kube-state-metrics", Condition: "kubeStateMetrics.enabled"},
		{Name: "node-exporter", Condition: "nodeExporter.enabled"},
	}
	return stubCharts{
		stubStackRepo:   {"kube-prometheus-stack": {"92.22.0": stack, "96.9.5": stack}},
		stubTraefikRepo: {"traefik": {"39.0.9": {{Name: "traefik"}}, "43.4.0": {{Name: "traefik"}}}},
	}
}

func chartScan(t *testing.T, charts chartidentity.ChartContents, argv ...string) (Result, error) {
	t.Helper()
	request, err := ParseArgs(argv)
	if err != nil {
		return Result{}, err
	}
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	return Run(request, Options{Knowledge: knowledge, Build: &testBuild, Charts: charts})
}

func mustChartScan(t *testing.T, charts chartidentity.ChartContents, argv ...string) Result {
	t.Helper()
	result, err := chartScan(t, charts, argv...)
	if err != nil {
		t.Fatalf("scan %q: %v", argv, err)
	}
	checkInvariants(t, result.Report)
	return result
}

// requireUnchecked holds what a recognised chart must give: exit 11, no
// finding or pass for any name, and nothing named is covered.
func requireUnchecked(t *testing.T, result Result, names ...string) {
	t.Helper()
	if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown {
		t.Fatalf("exit %d verdict %s", result.Exit, result.Report.Verdict)
	}
	for _, name := range names {
		for _, pass := range result.Report.Passes {
			if pass.Component == name {
				t.Fatalf("a pass for %s: %+v", name, pass)
			}
		}
		for _, finding := range result.Report.Findings {
			if finding.Component == name {
				t.Fatalf("a finding for %s: %+v", name, finding)
			}
		}
		for _, component := range result.Report.Inventory {
			if component.Name == name && component.Covered {
				t.Fatalf("%s is covered", name)
			}
		}
		for _, path := range result.Report.Paths {
			if path.Component == name && len(path.Hops) != 0 {
				t.Fatalf("hops for %s: %+v", name, path)
			}
		}
	}
}

// componentGapText joins the gaps of one component.
func componentGapText(report scanreport.Report, component string) string {
	var out []string
	for _, gap := range report.Gaps {
		if gap.Component == component {
			out = append(out, gap.Detail+" | "+gap.Action)
		}
	}
	return strings.Join(out, "\n")
}

var stackNames = []string{"prometheus-operator", "prometheus", "alertmanager", "grafana", "kube-state-metrics", "node-exporter"}

func requireStackGaps(t *testing.T, result Result, except ...string) {
	t.Helper()
	for _, name := range stackNames {
		text := componentGapText(result.Report, name)
		listed := false
		for _, left := range except {
			listed = listed || left == name
		}
		if listed {
			if strings.Contains(text, "chart kube-prometheus-stack installs") {
				t.Fatalf("%s is switched off but has a gap: %s", name, text)
			}
			continue
		}
		if !strings.Contains(text, "chart kube-prometheus-stack installs "+name) {
			t.Fatalf("no gap naming %s: %q (all %v)", name, text, result.Report.Gaps)
		}
	}
}

func TestScanChartNameAsComponentNamesWhatItInstalls(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	result := mustChartScan(t, stubContents(), args(paths, "--from", "kube-prometheus-stack=92.22.0", "--to", "kube-prometheus-stack=96.9.5")...)
	requireUnchecked(t, result, append([]string{"kube-prometheus-stack"}, stackNames...)...)
	requireStackGaps(t, result)
	text := componentGapText(result.Report, "kube-prometheus-stack")
	if !strings.Contains(text, "is a Helm chart, not a component") || !strings.Contains(text, "from 92.22.0 to 96.9.5") {
		t.Fatalf("chart gap %q", text)
	}
	if !strings.Contains(componentGapText(result.Report, "prometheus-operator"), "--from prometheus-operator=VERSION") {
		t.Fatalf("no flag named: %q", componentGapText(result.Report, "prometheus-operator"))
	}
}

// Without chart contents, an unrecorded name, or a source the name is not
// published at, the call is refused exactly as before.
func TestScanChartNameNotRecognisedStaysRefused(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	for name, c := range map[string]struct {
		charts chartidentity.ChartContents
		argv   []string
	}{
		"no contents":    {nil, []string{"--to", "kube-prometheus-stack=96.9.5"}},
		"unknown name":   {stubContents(), []string{"--to", "kube-prometheus-stak=96.9.5"}},
		"other source":   {stubContents(), []string{"--chart", "kube-prometheus-stack=kube-prometheus-stack@https://charts.example.test", "--to", "kube-prometheus-stack=96.9.5"}},
		"other chart":    {stubContents(), []string{"--chart", "kube-prometheus-stack=traefik", "--to", "kube-prometheus-stack=96.9.5"}},
		"not installed":  {stubContents(), []string{"--chart", "keda=kube-prometheus-stack", "--to", "keda=96.9.5"}},
		"unrecorded ver": {stubContents(), []string{"--chart", "prometheus=kube-prometheus-stack", "--to", "prometheus=1.0.0"}},
		"source differs": {stubContents(), []string{"--chart", "prometheus=kube-prometheus-stack@https://charts.example.test", "--to", "prometheus=96.9.5"}},
	} {
		_, err := chartScan(t, c.charts, args(paths, c.argv...)...)
		var usageErr *UsageError
		if !errors.As(err, &usageErr) {
			t.Errorf("%s: want a refusal, got %v", name, err)
		}
	}
}

// A chart declaration of a component the chart installs, with no reviewed
// chart source, is not checked and says why; nothing reads the chart version
// as the component version.
func TestScanChartDeclarationOfInstalledComponent(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	result := mustChartScan(t, stubContents(), args(paths, "--chart", "prometheus=kube-prometheus-stack", "--from", "prometheus=92.22.0", "--to", "prometheus=96.9.5")...)
	requireUnchecked(t, result, stackNames...)
	requireStackGaps(t, result)
	if text := componentGapText(result.Report, "prometheus"); !strings.Contains(text, "no reviewed chart source") || !strings.Contains(text, "chart versions") {
		t.Fatalf("chart gap %q", text)
	}
}

func TestScanTraefikChartNamesTheComponent(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	result := mustChartScan(t, stubContents(), args(paths, "--chart", "traefik=traefik", "--from", "traefik=39.0.9", "--to", "traefik=43.4.0")...)
	requireUnchecked(t, result, "traefik")
	if text := componentGapText(result.Report, "traefik"); !strings.Contains(text, "chart traefik installs traefik") || !strings.Contains(text, "a chart version is not its version") {
		t.Fatalf("gap %q", text)
	}
	// An application version given without --chart is not read as a chart version.
	plain := mustChartScan(t, stubContents(), args(paths, "--to", "traefik=3.8.2")...)
	if text := componentGapText(plain.Report, "traefik"); strings.Contains(text, "chart") {
		t.Fatalf("app version read as chart version: %q", text)
	}
}

func TestScanChartVersionNotRecorded(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	result := mustChartScan(t, stubContents(), args(paths, "--to", "kube-prometheus-stack=97.0.0")...)
	requireUnchecked(t, result, stackNames...)
	if text := componentGapText(result.Report, "kube-prometheus-stack"); !strings.Contains(text, "version 97.0.0: what it installs is not recorded") {
		t.Fatalf("gap %q", text)
	}
	if text := componentGapText(result.Report, "grafana"); text != "" {
		t.Fatalf("components taken from another version: %q", text)
	}
}

func TestScanChartNameOfSeveralRepositories(t *testing.T) {
	t.Parallel()
	charts := stubContents()
	charts["https://charts.example.test"] = map[string]map[string][]chartidentity.ChartComponent{"kube-prometheus-stack": {"96.9.5": {{Name: "keda"}}}}
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	result := mustChartScan(t, charts, args(paths, "--to", "kube-prometheus-stack=96.9.5")...)
	requireUnchecked(t, result, "kube-prometheus-stack")
	if text := componentGapText(result.Report, "kube-prometheus-stack"); !strings.Contains(text, "several repositories") || componentGapText(result.Report, "keda")+componentGapText(result.Report, "grafana") != "" {
		t.Fatalf("gaps %v", result.Report.Gaps)
	}
	named := mustChartScan(t, charts, args(paths, "--chart", "kube-prometheus-stack=kube-prometheus-stack@"+stubStackRepo, "--to", "kube-prometheus-stack=96.9.5")...)
	requireStackGaps(t, named)
}

// A sub-chart switched off by values files declared complete is left out;
// without that declaration, or with any other value, it stays a gap. Scan does
// not read the value of an assignment, so a key an assignment sets switches
// nothing off.
func TestScanChartSubChartSwitchedOff(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	_, values := files(t, map[string]string{"values.yaml": "grafana:\n  enabled: false\nkubeStateMetrics:\n  enabled: false\nalertmanager:\n  enabled: \"false\"\nnodeExporter:\n  enabled: null\n"})
	base := []string{"--chart", "prometheus=kube-prometheus-stack", "--to", "prometheus=96.9.5", "--helm-values", values[0]}
	complete := mustChartScan(t, stubContents(), args(paths, append(base, "--helm-values-complete")...)...)
	requireUnchecked(t, complete, stackNames...)
	requireStackGaps(t, complete, "grafana", "kube-state-metrics")
	notes := strings.Join(complete.Report.Notes, "\n")
	for _, want := range []string{"grafana is left out", "kube-state-metrics is left out"} {
		if !strings.Contains(notes, want) {
			t.Fatalf("notes %v", complete.Report.Notes)
		}
	}
	if len(complete.Report.Provenance.HelmValues) != 1 || len(complete.Report.Provenance.HelmValues[0].Files) != 1 {
		t.Fatalf("values read but not recorded: %+v", complete.Report.Provenance.HelmValues)
	}
	partial := mustChartScan(t, stubContents(), args(paths, base...)...)
	requireStackGaps(t, partial)
	assigned := mustChartScan(t, stubContents(), args(paths, append(base, "--helm-set", "grafana.enabled=false", "--helm-values-complete")...)...)
	requireStackGaps(t, assigned, "kube-state-metrics")
}

const stackWorkload = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: operator\n  namespace: monitoring\n  labels:\n    helm.sh/chart: kube-prometheus-stack-96.9.5\nspec:\n  template:\n    spec:\n      containers:\n      - name: operator\n        image: registry.example.test/operator:v0.1.0\n"

// A chart label in the manifests adds notes only: the verdict, gaps and
// passes are those of the same scan without chart contents.
func TestScanChartLabelAddsNotesOnly(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"a.yaml": stackWorkload})
	argv := args(paths, "--to", "kubernetes=1.25.3", "--from", "kubernetes=1.24.17", "--from", "grafana=11.0.0", "--to", "grafana=11.1.0")
	plain := mustChartScan(t, nil, argv...)
	with := mustChartScan(t, stubContents(), argv...)
	if plain.Exit != with.Exit || !reflect.DeepEqual(plain.Report.Gaps, with.Report.Gaps) || !reflect.DeepEqual(plain.Report.Passes, with.Report.Passes) || !reflect.DeepEqual(plain.Report.Findings, with.Report.Findings) {
		t.Fatalf("a chart label changed the answer: %v / %v", plain.Report.Gaps, with.Report.Gaps)
	}
	notes := strings.Join(with.Report.Notes, "\n")
	if !strings.Contains(notes, "chart kube-prometheus-stack 96.9.5, which installs prometheus-operator") || !strings.Contains(notes, "--from prometheus-operator=VERSION") {
		t.Fatalf("notes %v", with.Report.Notes)
	}
	if strings.Contains(notes, "installs grafana") {
		t.Fatalf("a declared component is named again: %v", with.Report.Notes)
	}
	if strings.Contains(strings.Join(plain.Report.Notes, "\n"), "which installs") {
		t.Fatalf("notes without chart contents: %v", plain.Report.Notes)
	}
}

// A chart label of an unrecorded name, a malformed version or a recorded name
// with an unrecorded version names no component.
func TestScanChartLabelNotRecognised(t *testing.T) {
	t.Parallel()
	for label, want := range map[string]string{
		"other-chart-96.9.5":              "",
		"kube-prometheus-stack-96.9":      "",
		"kube-prometheus-stack":           "",
		"kube-prometheus-stack-99.0.0":    "what it installs is not recorded",
		"my-kube-prometheus-stack-96.9.5": "",
	} {
		_, paths := files(t, map[string]string{"a.yaml": strings.ReplaceAll(stackWorkload, "kube-prometheus-stack-96.9.5", label)})
		result := mustChartScan(t, stubContents(), args(paths, "--to", "kubernetes=1.25.3")...)
		notes := strings.Join(result.Report.Notes, "\n")
		if strings.Contains(notes, "which installs") || (want != "" && !strings.Contains(notes, want)) || (want == "" && strings.Contains(notes, "not recorded")) {
			t.Fatalf("%s: notes %v", label, result.Report.Notes)
		}
	}
}
