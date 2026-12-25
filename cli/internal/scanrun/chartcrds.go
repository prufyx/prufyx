// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"fmt"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/extract/chartcrds"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// chartCRDSteps names the CustomResourceDefinition step of every declared
// chart step whose chart is recorded. It reads the inventory and only adds
// gaps: no pass and no finding, so it can never make a call pass. A step it
// cannot compare is said to be not compared.
func chartCRDSteps(report *scanreport.Report) error {
	for _, component := range report.Inventory {
		if component.Chart == "" || component.Target == "" {
			continue
		}
		table, err := chartcrds.LoadTable()
		if err != nil {
			return ErrIntegrity
		}
		name, source, withSource := strings.Cut(component.Chart, "@")
		chart, recorded := table.Chart(name)
		if !recorded {
			continue
		}
		// Only a declared version is a chart version: one read from the
		// manifests is an application version.
		from := ""
		if component.CurrentSource == string(scanconfig.FromFlag) || component.CurrentSource == string(scanconfig.FromFile) {
			from = chartVersion(component.Current)
		}
		to := chartVersion(component.Target)
		if from == to {
			continue
		}
		add := func(key scanreport.GapKey, args ...any) {
			report.Gaps = append(report.Gaps, scanreport.NewGap(component.Name, nil, key, args...))
		}
		notCompared := func(why, repo string) {
			shown := from
			if shown == "" {
				shown = "(not declared)"
			}
			add(scanreport.GapChartCRDNotCompared, name, shown, to, why, repo)
		}
		if withSource {
			normal, err := chartidentity.NormalizeRepoURL(source)
			if err != nil || normal != chart.Repo {
				notCompared("this repository is not recorded", "YOUR-REPOSITORY")
				continue
			}
		}
		if from == "" {
			notCompared("the current chart version is not declared", chart.Repo)
			continue
		}
		diff, found, err := table.Diff(name, from, to)
		if err != nil {
			return ErrIntegrity
		}
		if !found {
			notCompared("a chart version is not recorded", chart.Repo)
			continue
		}
		if slices.Compare(releaseOf(from), releaseOf(to)) > 0 {
			notCompared("this is a downgrade", chart.Repo)
			continue
		}
		var apply, templated, removed []string
		added, changed := 0, 0
		for _, d := range diff.Added {
			if d.Ships == chartcrds.ShipsCRDs {
				apply, added = append(apply, d.Name), added+1
			} else {
				templated = append(templated, d.Name)
			}
		}
		for _, c := range diff.Changed {
			if c.To.Ships == chartcrds.ShipsCRDs {
				apply, changed = append(apply, c.Name), changed+1
			} else {
				templated = append(templated, c.Name)
			}
		}
		for _, d := range diff.Removed {
			removed = append(removed, d.Name)
		}
		if len(apply) > 0 {
			add(scanreport.GapChartCRDApply, name, from, to, fmt.Sprintf("%d added, %d changed: %s", added, changed, firstOf(apply)), chart.Repo)
		}
		if len(templated) > 0 {
			add(scanreport.GapChartCRDTemplates, name, from, to, firstOf(templated))
		}
		if len(removed) > 0 {
			add(scanreport.GapChartCRDRemoved, name, from, to, firstOf(removed))
		}
		for _, required := range diff.Required {
			if len(required.Added)+len(required.Changed)+len(required.Removed) == 0 {
				continue
			}
			i := slices.IndexFunc(chart.Requirements, func(q chartcrds.TableRequirement) bool { return q.Name == required.Name })
			if i < 0 {
				return ErrIntegrity
			}
			add(scanreport.GapChartCRDRequired, name, from, to, required.AppFrom, required.Name, chart.Requirements[i].After.URL, required.Cite)
		}
		if !diff.Complete {
			notCompared("part of a chart could not be read", chart.Repo)
		}
	}
	return nil
}

// chartVersion is the version as the table writes it.
func chartVersion(version string) string {
	if normal, ok := chartidentity.NormalizeVersion(version); ok {
		return normal
	}
	return version
}

// releaseOf orders two recorded chart versions, which are X.Y.Z.
func releaseOf(version string) []int {
	var x, y, z int
	_, _ = fmt.Sscanf(version, "%d.%d.%d", &x, &y, &z)
	return []int{x, y, z}
}

// firstOf names the first of the sorted definitions and counts the others.
func firstOf(names []string) string {
	slices.Sort(names)
	if len(names) == 1 {
		return names[0]
	}
	return fmt.Sprintf("%s and %d more", names[0], len(names)-1)
}
