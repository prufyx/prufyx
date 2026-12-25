// SPDX-License-Identifier: AGPL-3.0-only

package chartidentity

// ChartComponent is one component a chart version installs.
type ChartComponent struct {
	// Name is the component's catalog name where it has one (for example
	// "prometheus-operator"), else the name of the dependency's chart.
	Name string
	// Condition is the condition of the dependency in the chart's
	// Chart.yaml, verbatim ("grafana.enabled", or a comma-separated list of
	// such keys). It is empty when the chart itself, or a dependency that
	// has no condition, installs the component.
	Condition string
}

// ChartContents says what published charts install. It carries names only:
// a chart version is never the version of a component it installs, and no
// component version is read from it.
type ChartContents interface {
	// Repositories lists, sorted, the repository URLs (in NormalizeRepoURL
	// form) that publish a chart of this name. It is empty when the name is
	// not recorded.
	Repositories(chart string) []string
	// Components returns what chartVersion (in NormalizeVersion form) of the
	// chart at repoURL installs, in a stable order. It returns false when
	// that exact version is not recorded.
	Components(repoURL, chart, chartVersion string) ([]ChartComponent, bool)
}
