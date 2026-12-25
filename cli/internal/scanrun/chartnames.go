// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/scanlisted"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// Recognising a chart name only names gaps and notes. No component version is
// read from a chart version, nothing is covered and no rule runs, so a
// recognised name can never make a call pass.

// recognisedChart is a chart name, as declared, that the chart contents hold.
type recognisedChart struct {
	name string
	// repos holds the one repository the declared source names, or every
	// repository that publishes the name when none was declared.
	repos []string
}

// recogniseChart reads NAME or NAME@SOURCE. A source that does not publish a
// chart of that name leaves the chart unrecognised.
func recogniseChart(charts chartidentity.ChartContents, spec string) (recognisedChart, bool) {
	if charts == nil {
		return recognisedChart{}, false
	}
	name, source, withSource := strings.Cut(spec, "@")
	if name == "" || withSource && source == "" {
		return recognisedChart{}, false
	}
	repos := charts.Repositories(name)
	if withSource {
		normal, err := chartidentity.NormalizeRepoURL(source)
		if err != nil || !slices.Contains(repos, normal) {
			return recognisedChart{}, false
		}
		repos = []string{normal}
	}
	return recognisedChart{name: name, repos: repos}, len(repos) > 0
}

// components returns what one recorded version of the chart installs. It
// answers only when one repository publishes the chart.
func (c recognisedChart) components(charts chartidentity.ChartContents, version string) ([]chartidentity.ChartComponent, bool) {
	normal, ok := chartidentity.NormalizeVersion(version)
	if !ok || len(c.repos) != 1 {
		return nil, false
	}
	return charts.Components(c.repos[0], c.name, normal)
}

// chartNameAlone reports a name that was declared as a component but is only a
// chart: the catalog and the listed names do not hold it, and every chart
// declaration of it names that same chart.
func chartNameAlone(charts chartidentity.ChartContents, catalog componentCatalog, effective scanconfig.Effective, slug string) bool {
	if _, known := catalog.Component(slug); known || scanlisted.Listed(slug) || slices.Contains(catalog.Projects(), slug) {
		return false
	}
	spec := slug
	if helm, declared := effective.Helm[slug]; declared {
		spec = helm.Chart.Value
	}
	chart, ok := recogniseChart(charts, spec)
	return ok && chart.name == slug
}

// splitChartDeclarations sets aside a catalog component declared as a chart
// hop of a recognised chart that has no reviewed chart-source row, when the
// chart is named like the component or a declared version of it installs the
// component. Everything else is left to resolveCharts, which refuses it.
func splitChartDeclarations(charts chartidentity.ChartContents, effective *scanconfig.Effective) ([]UnknownComponent, error) {
	if charts == nil {
		return nil, nil
	}
	slugs := make([]string, 0, len(effective.Helm))
	for slug := range effective.Helm {
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)
	var out []UnknownComponent
	for _, slug := range slugs {
		chart, ok := recogniseChart(charts, effective.Helm[slug].Chart.Value)
		if !ok {
			continue
		}
		// A row of any state, withdrawn and expired included, keeps the
		// reviewed route and its refusals.
		// Every row is counted, usable or not, whatever the instant.
		rows, err := chartidentity.LookupProjectChart(slug, chart.name, time.Time{})
		if err != nil {
			return nil, ErrIntegrity
		}
		if len(rows.Usable) > 0 || rows.Unusable > 0 {
			continue
		}
		installs := chart.name == slug
		for _, version := range []string{effective.Current[slug].Value, effective.Target[slug].Value} {
			components, _ := chart.components(charts, version)
			installs = installs || slices.ContainsFunc(components, func(c chartidentity.ChartComponent) bool { return c.Name == slug })
		}
		if !installs {
			continue
		}
		declared := declaredOf(*effective, slug)
		declared.Component, declared.Reason = slug, UnknownNotCovered
		declared.byChart = true
		helm := effective.Helm[slug]
		declared.helm = &helm
		out = append(out, declared)
		dropComponent(effective, slug)
	}
	return out, nil
}

// chartRun names what the recognised charts of the set-aside components
// install.
type chartRun struct {
	charts    chartidentity.ChartContents
	catalog   componentCatalog
	effective scanconfig.Effective
	configDir string
	request   Request
	report    *scanreport.Report
}

// setAside reports one set-aside component whose chart, declared or named, is
// recognised. It returns false when the component has no recognised chart and
// is reported as any other set-aside name. A name that scan lists keeps its
// own gap and only gains the gaps of what the chart installs.
func (r chartRun) setAside(u UnknownComponent) (bool, error) {
	spec := u.chart
	listed := scanlisted.Listed(u.Component) || slices.Contains(r.catalog.Projects(), u.Component) || isCommunity(u.Component)
	if _, known := r.catalog.Component(u.Component); spec == "" && !listed && !known {
		// The name is the chart itself; its versions are chart versions.
		spec = u.Component
	}
	chart, ok := recogniseChart(r.charts, spec)
	if !ok {
		return false, nil
	}
	switch {
	case u.byChart:
		r.addInventory(u)
		r.gap(u.Component, scanreport.GapChartNoRules, u.Component, chart.name, spanOf(u))
	case !listed:
		r.addInventory(u)
		r.gap(u.Component, scanreport.GapChartNotComponent, u.Component, spanOf(u))
	default:
		addSetAside(r.report, u)
	}
	values, complete, err := r.values(u, chart)
	if err != nil {
		return true, err
	}
	r.installed(u, chart, values, complete)
	return true, nil
}

func (r chartRun) addInventory(u UnknownComponent) {
	r.report.Inventory = append(r.report.Inventory, scanreport.Component{
		Name: u.Component, Current: u.current, CurrentSource: u.currentSource,
		Target: u.target, TargetSource: u.targetSource, Chart: u.chart,
	})
}

func (r chartRun) gap(component string, key scanreport.GapKey, args ...any) {
	r.report.Gaps = append(r.report.Gaps, scanreport.NewGap(component, nil, key, args...))
}

// values reads the values declared for the chart, so that a sub-chart they
// switch off is not named as installed.
func (r chartRun) values(u UnknownComponent, chart recognisedChart) (map[string]any, bool, error) {
	if u.helm == nil || !u.helm.Values.Set && !u.helm.Set.Set {
		return nil, false, nil
	}
	source := ""
	if len(chart.repos) == 1 {
		source = chart.repos[0]
	}
	decl := &chartDeclaration{
		slug: u.Component, complete: u.helm.Complete.Set && u.helm.Complete.Value,
		provenance: scanreport.HelmValues{Component: u.Component, Chart: chart.name, Source: source, Files: []scanreport.HelmValuesFile{}},
	}
	decl.provenance.Declared = decl.complete
	if err := readChartValues(decl, *u.helm, r.configDir, r.request); err != nil {
		return nil, false, err
	}
	r.report.Provenance.HelmValues = append(r.report.Provenance.HelmValues, decl.provenance)
	return decl.values, decl.complete, nil
}

// installed names every component the chart installs at the declared
// versions, except those the scan is given versions for.
func (r chartRun) installed(u UnknownComponent, chart recognisedChart, values map[string]any, complete bool) {
	if len(chart.repos) > 1 {
		r.gap(u.Component, scanreport.GapChartSeveralRepository, chart.name, strings.Join(chart.repos, ", "))
		return
	}
	var names []string
	// conditions holds, by component, the condition of every recorded
	// version that installs it.
	conditions := map[string][]string{}
	var read []string
	for _, version := range []string{u.current, u.target} {
		if version == "" || slices.Contains(read, version) {
			continue
		}
		read = append(read, version)
		components, recorded := chart.components(r.charts, version)
		if !recorded {
			r.gap(u.Component, scanreport.GapChartUnrecorded, chart.name, version)
			continue
		}
		for _, component := range components {
			if _, seen := conditions[component.Name]; !seen {
				names = append(names, component.Name)
			}
			conditions[component.Name] = append(conditions[component.Name], component.Condition)
		}
	}
	for _, name := range names {
		if _, targeted := r.effective.Target[name]; targeted {
			continue
		}
		condition, off := "", complete
		for _, c := range conditions[name] {
			key, isOff := switchedOff(values, c)
			off = off && isOff
			if isOff {
				condition = key
			} else if c != "" {
				condition = c
			}
		}
		switch {
		case off:
			r.report.Notes = append(r.report.Notes, scanreport.Text(scanreport.NoteChartLeftOut, name, condition, chart.name))
		case !scanAccepts(r.catalog, name):
			r.gap(name, scanreport.GapChartInstallsUnknown, chart.name, name)
		case condition != "":
			r.gap(name, scanreport.GapChartInstallsCondition, chart.name, name, condition)
		default:
			r.gap(name, scanreport.GapChartInstalls, chart.name, name)
		}
	}
}

// scanAccepts reports a name that --from and --to take.
func scanAccepts(catalog componentCatalog, name string) bool {
	_, known := catalog.Component(name)
	return known || scanlisted.Listed(name)
}

// switchedOff applies a Chart.yaml dependency condition to the merged values:
// of its comma-separated keys the first one set to a boolean decides. The
// component is off only when that boolean is false; the key is returned.
func switchedOff(values map[string]any, condition string) (string, bool) {
	for _, key := range strings.Split(condition, ",") {
		key = strings.TrimSpace(key)
		var node any = values
		for _, part := range strings.Split(key, ".") {
			object, ok := node.(map[string]any)
			if !ok {
				node = nil
				break
			}
			node = object[part]
		}
		if enabled, ok := node.(bool); ok {
			return key, !enabled
		}
	}
	return "", false
}

// labelNotes names what a chart seen in the helm.sh/chart label of a workload
// installs. A label says nothing about the repository or about a version of a
// component, so it gives notes only and never changes the answer. A component
// whose current version is known, or that the call set aside, is not named
// again. It reads effective as it stands after detection.
func (r chartRun) labelNotes(labels []string, setAside []UnknownComponent) {
	named := map[string]bool{}
	for name := range r.effective.Current {
		named[name] = true
	}
	for _, u := range setAside {
		named[u.Component] = true
	}
	sort.Strings(labels)
	for _, label := range slices.Compact(labels) {
		name, version, ok := r.splitLabel(label)
		if !ok {
			continue
		}
		chart, _ := recogniseChart(r.charts, name)
		if len(chart.repos) > 1 {
			r.note(scanreport.NoteChartSeveral, name, version)
			continue
		}
		components, recorded := chart.components(r.charts, version)
		if !recorded {
			r.note(scanreport.NoteChartUnrecorded, name, version)
			continue
		}
		for _, component := range components {
			if named[component.Name] {
				continue
			}
			switch {
			case !scanAccepts(r.catalog, component.Name):
				r.note(scanreport.NoteChartUnknown, name, version, component.Name)
			case component.Condition != "":
				r.note(scanreport.NoteChartConditional, name, version, component.Name, component.Condition)
			default:
				r.note(scanreport.NoteChartInstalls, name, version, component.Name)
			}
		}
	}
}

// workloadChartLabels are the helm.sh/chart labels of the workloads.
func workloadChartLabels(documents []intake.Document) []string {
	var out []string
	for _, document := range documents {
		for _, labels := range labelSets(document) {
			if value := labels[labelHelmChart]; value != "" {
				out = append(out, value)
			}
		}
	}
	return out
}

func (r chartRun) note(format string, args ...any) {
	r.report.Notes = append(r.report.Notes, scanreport.Text(format, args...))
}

// splitLabel reads "<chart>-<X.Y.Z>" for a recorded chart name.
func (r chartRun) splitLabel(label string) (string, string, bool) {
	i := strings.LastIndex(label, "-")
	if i <= 0 {
		return "", "", false
	}
	version, ok := chartidentity.NormalizeVersion(label[i+1:])
	if !ok || len(r.charts.Repositories(label[:i])) == 0 {
		return "", "", false
	}
	return label[:i], version, true
}
