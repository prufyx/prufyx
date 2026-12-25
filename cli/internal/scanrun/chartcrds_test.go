// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract/chartcrds"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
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

// syntheticCRDTable records chart "synthetic": 2.0.0 changes a definition in
// its templates and no longer ships another, and 3.0.0 is 2.0.0 with a part
// that could not be read.
func syntheticCRDTable() (*chartcrds.Table, error) {
	definition := func(name, ships, rest string) chartcrds.Definition {
		return chartcrds.Definition{Name: name, Ships: ships, RestSHA256: rest}
	}
	version := func(v, set string, gaps ...string) chartcrds.TableVersion {
		return chartcrds.TableVersion{Version: v, TableInput: chartcrds.TableInput{Set: set, Gaps: gaps}}
	}
	return &chartcrds.Table{
		Definitions: map[string]chartcrds.Definition{
			"a1": definition("a.example.com", chartcrds.ShipsTemplates, "1"),
			"a2": definition("a.example.com", chartcrds.ShipsTemplates, "2"),
			"b":  definition("b.example.com", chartcrds.ShipsCRDs, "1"),
			"c":  definition("c.example.com", chartcrds.ShipsTemplates, "1"),
		},
		Sets: map[string][]string{"old": {"a1", "b"}, "new": {"a2", "c"}},
		Charts: []chartcrds.TableChart{{Chart: "synthetic", Repo: "https://charts.example.com/recorded",
			Versions: []chartcrds.TableVersion{version("1.0.0", "old"), version("2.0.0", "new"), version("3.0.0", "new", "not read")}}},
	}, nil
}

// syntheticCRDReport is an inventory of one declared step of that chart.
func syntheticCRDReport(chart, to string) scanreport.Report {
	return scanreport.Report{Inventory: []scanreport.Component{{
		Name: "project", Chart: chart, Current: "1.0.0", CurrentSource: string(scanconfig.FromFlag), Target: to,
	}}}
}

// Definitions in templates and definitions no longer shipped are each named,
// with no command that applies them, and a part that was not read is said.
func TestScanChartCRDStepTemplatesRemovedIncomplete(t *testing.T) {
	t.Parallel()
	for to, incomplete := range map[string]bool{"2.0.0": false, "3.0.0": true} {
		report := syntheticCRDReport("synthetic", to)
		if err := chartCRDSteps(&report, nil, syntheticCRDTable); err != nil {
			t.Fatal(err)
		}
		text := chartCRDText(report)
		for _, want := range []string{
			"its templates change CustomResourceDefinitions (a.example.com and 1 more)",
			"no longer ships CustomResourceDefinitions (b.example.com)",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q in:\n%s", to, want, text)
			}
		}
		if strings.Contains(text, "apply --server-side") || strings.Contains(text, "part of a chart could not be read") != incomplete {
			t.Errorf("%s:\n%s", to, text)
		}
		if len(report.Passes) != 0 || len(report.Findings) != 0 {
			t.Errorf("%s: %d passes, %d findings", to, len(report.Passes), len(report.Findings))
		}
	}
}

// The inventory names a declared chart without its repository. The repository
// its declaration resolved to is the one checked: another one is not compared.
func TestScanChartCRDStepDeclaredSource(t *testing.T) {
	t.Parallel()
	for source, compared := range map[string]bool{
		"https://charts.example.com/recorded":  true,
		"https://charts.example.com/elsewhere": false,
		"":                                     false,
	} {
		report := syntheticCRDReport("synthetic", "2.0.0")
		declared := map[string]*chartDeclaration{"project": {chart: constraintengine.ChartRef{Source: source, Name: "synthetic"}}}
		if err := chartCRDSteps(&report, declared, syntheticCRDTable); err != nil {
			t.Fatal(err)
		}
		text := chartCRDText(report)
		if compared != strings.Contains(text, "no longer ships") || compared == strings.Contains(text, "not compared: this repository is not recorded") {
			t.Errorf("%q:\n%s", source, text)
		}
	}
}

// A repository that is not recorded is never printed back, declared or written
// after the chart name, and --redact leaves the gap free of it.
func TestScanChartCRDStepHidesRepository(t *testing.T) {
	t.Parallel()
	const private = "https://charts.internal.example.net/team"
	for name, tc := range map[string]struct {
		chart    string
		declared map[string]*chartDeclaration
	}{
		"after the name": {"synthetic@" + private, nil},
		"declared":       {"synthetic", map[string]*chartDeclaration{"project": {chart: constraintengine.ChartRef{Source: private, Name: "synthetic"}}}},
	} {
		report := syntheticCRDReport(tc.chart, "2.0.0")
		if err := chartCRDSteps(&report, tc.declared, syntheticCRDTable); err != nil {
			t.Fatal(err)
		}
		scanreport.Redact(&report)
		text := chartCRDText(report)
		if !strings.Contains(text, "--repo YOUR-REPOSITORY") || strings.Contains(text, "internal.example.net") {
			t.Errorf("%s:\n%s", name, text)
		}
	}
}

// A table that cannot be loaded ends the scan; it is not read as silence.
func TestScanChartCRDStepTableIntegrity(t *testing.T) {
	t.Parallel()
	report := syntheticCRDReport("synthetic", "2.0.0")
	broken := func() (*chartcrds.Table, error) { return nil, chartcrds.ErrRefused }
	if err := chartCRDSteps(&report, nil, broken); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("%v", err)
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
