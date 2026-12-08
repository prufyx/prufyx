// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	_ "embed"
	"fmt"
	"slices"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// CohortSchema identifies the fixed-cohort file.
const CohortSchema = "prufyx.io/coverage-fixed-cohort/v1"

// CohortPath is the repository path of the fixed-cohort file. The cohort is
// the denominator of the headline numbers: it is fixed so that a number can
// only move by its own pairs, never by growing or shrinking the set. A
// project leaves it only through a documented change of this file.
const CohortPath = "cli/internal/maintainer/coveragereport/data/fleet-cohort.json"

// ClassCatalogueOnly is the one reason a cohort project is catalogue-only:
// it is a library, a specification or a tool with no install upgrade
// surface, so no upgrade of it can be decided on a cluster.
const ClassCatalogueOnly = "library-specification-or-tool"

// Cohort groups of a project row.
const (
	CohortCatalogueOnly = "catalogue-only"
	CohortExpanded      = "expanded"
)

const maxCohortProjects = 1024

//go:embed data/fleet-cohort.json
var embeddedCohort []byte

// CohortProject is one project of the cohort with the lines of the window it
// was counted on.
type CohortProject struct {
	Project string   `json:"project"`
	Lines   []string `json:"lines"`
}

// CohortCatalogueOnlyEntry is one catalogue-only project of the cohort.
type CohortCatalogueOnlyEntry struct {
	Project string `json:"project"`
	Class   string `json:"class"`
}

// CohortFile is the fixed cohort: the CNCF projects it was counted on, each
// with the exact lines of its window, and the number of window pairs they
// hold.
type CohortFile struct {
	Schema        string                     `json:"schema"`
	Window        int                        `json:"window"`
	Pairs         int                        `json:"pairs"`
	Projects      []CohortProject            `json:"projects"`
	CatalogueOnly []CohortCatalogueOnlyEntry `json:"catalogueOnly"`
}

// CohortInfo is what a report says about the cohort it applied.
type CohortInfo struct {
	Digest string `json:"digest"`
	// Pairs is the fixed number of window pairs of the cohort, the
	// catalogue-only projects included.
	Pairs int `json:"pairs"`
	// CatalogueOnly lists the catalogue-only projects, sorted.
	CatalogueOnly []string `json:"catalogueOnly"`
	// CatalogueOnlyPairs is the number of their window pairs.
	CatalogueOnlyPairs int `json:"catalogueOnlyPairs"`
}

// ParseCohort strictly decodes and validates a cohort file: unknown
// members refused, projects sorted and unique, each with exactly a window of
// ascending release lines, catalogue-only projects a sorted, unique subset
// with the one class.
func ParseCohort(raw []byte) (CohortFile, error) {
	var f CohortFile
	if err := strictDecode(raw, &f, "cohort"); err != nil {
		return CohortFile{}, err
	}
	bad := func(what string) error { return fmt.Errorf("%w: cohort: %s", ErrInvalid, what) }
	switch {
	case f.Schema != CohortSchema:
		return CohortFile{}, bad("unknown schema")
	case f.Window != DefaultWindow:
		return CohortFile{}, bad("the window must be the default window")
	case len(f.Projects) == 0 || len(f.Projects) > maxCohortProjects:
		return CohortFile{}, bad("projects must hold 1 to 1024 projects")
	case f.Pairs != len(f.Projects)*(DefaultWindow-1):
		return CohortFile{}, bad("pairs must be the window pairs of every project")
	case f.CatalogueOnly == nil:
		return CohortFile{}, bad("catalogueOnly must be an array")
	}
	in := map[string]bool{}
	for i, p := range f.Projects {
		if !slugRE.MatchString(p.Project) {
			return CohortFile{}, bad("bad project slug")
		}
		if i > 0 && f.Projects[i-1].Project >= p.Project {
			return CohortFile{}, bad("projects must be sorted and unique")
		}
		if len(p.Lines) != f.Window {
			return CohortFile{}, bad(p.Project + ": lines must hold exactly the window")
		}
		for j, l := range p.Lines {
			if !lineattest.ValidLine(l) || (j > 0 && !lineattest.LineLess(p.Lines[j-1], l)) {
				return CohortFile{}, bad(p.Project + ": lines must be ascending release lines")
			}
		}
		in[p.Project] = true
	}
	for i, c := range f.CatalogueOnly {
		switch {
		case !in[c.Project]:
			return CohortFile{}, bad("a catalogue-only project is not in the cohort")
		case c.Class != ClassCatalogueOnly:
			return CohortFile{}, bad("catalogue-only class is not in the closed list")
		case i > 0 && f.CatalogueOnly[i-1].Project >= c.Project:
			return CohortFile{}, bad("catalogue-only projects must be sorted and unique")
		}
	}
	return f, nil
}

// cohortGroups returns, when the cohort applies, the group of every CNCF
// project ("" for a fixed-cohort project, CohortCatalogueOnly or
// CohortExpanded) and the info the report carries; nil when it does not
// apply. It applies only when every cohort project is a CNCF project of the
// snapshot (under the catalog the report is computed with) whose last lines
// are exactly the window the cohort was counted on: the same pairs, whichever
// file holds them. A report it does not apply to prints no cohort sentence at
// all, so the README of the repository (which the head test regenerates and
// compares) cannot lose a cohort project silently: the test of the pinned
// snapshot's cohort fails first.
func cohortGroups(raw []byte, lines map[string][]string, cncf map[string]bool) (map[string]string, *CohortInfo, error) {
	f, err := ParseCohort(raw)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range f.Projects {
		have := lines[p.Project]
		if !cncf[p.Project] || len(have) < f.Window || !slices.Equal(have[len(have)-f.Window:], p.Lines) {
			return nil, nil, nil
		}
	}
	groups := map[string]string{}
	for slug := range cncf {
		groups[slug] = CohortExpanded
	}
	for _, p := range f.Projects {
		groups[p.Project] = ""
	}
	info := &CohortInfo{Digest: digestOf(raw), Pairs: f.Pairs, CatalogueOnly: []string{}}
	for _, c := range f.CatalogueOnly {
		groups[c.Project] = CohortCatalogueOnly
		info.CatalogueOnly = append(info.CatalogueOnly, c.Project)
	}
	return groups, info, nil
}
