// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	_ "embed"
	"fmt"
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

// CohortCatalogueOnlyEntry is one catalogue-only project of the cohort.
type CohortCatalogueOnlyEntry struct {
	Project string `json:"project"`
	Class   string `json:"class"`
}

// CohortFile is the fixed cohort: the CNCF projects of one pinned lines
// snapshot and the number of window pairs they hold.
type CohortFile struct {
	Schema string `json:"schema"`
	// LinesDigest binds the cohort to the pinned snapshot it was counted
	// on. A report of another snapshot does not apply the cohort.
	LinesDigest   string                     `json:"linesDigest"`
	Window        int                        `json:"window"`
	Pairs         int                        `json:"pairs"`
	Projects      []string                   `json:"projects"`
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
// members refused, projects sorted and unique, catalogue-only projects a
// sorted, unique subset with the one class.
func ParseCohort(raw []byte) (CohortFile, error) {
	var f CohortFile
	if err := strictDecode(raw, &f, "cohort"); err != nil {
		return CohortFile{}, err
	}
	bad := func(what string) error { return fmt.Errorf("%w: cohort: %s", ErrInvalid, what) }
	switch {
	case f.Schema != CohortSchema:
		return CohortFile{}, bad("unknown schema")
	case !sourceDigestRE.MatchString(f.LinesDigest):
		return CohortFile{}, bad("linesDigest must be sha256:<64 hex>")
	case f.Window != DefaultWindow:
		return CohortFile{}, bad("the window must be the default window")
	case len(f.Projects) == 0 || len(f.Projects) > maxCohortProjects:
		return CohortFile{}, bad("projects must hold 1 to 1024 slugs")
	case f.Pairs != len(f.Projects)*(DefaultWindow-1):
		return CohortFile{}, bad("pairs must be the window pairs of every project")
	case f.CatalogueOnly == nil:
		return CohortFile{}, bad("catalogueOnly must be an array")
	}
	in := map[string]bool{}
	for i, p := range f.Projects {
		if !slugRE.MatchString(p) {
			return CohortFile{}, bad("bad project slug")
		}
		if i > 0 && f.Projects[i-1] >= p {
			return CohortFile{}, bad("projects must be sorted and unique")
		}
		in[p] = true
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
// apply. It applies only to the snapshot with linesDigest and only when
// every cohort project is a CNCF project of it under the catalog the report
// is computed with. A report it does not apply to prints no cohort sentence
// at all, so the README of the repository (which the head test regenerates
// and compares) cannot lose a cohort project silently: the test of the
// pinned snapshot's cohort fails first. Once it applies, a pair count that
// differs from the file is an error (Compute).
func cohortGroups(raw []byte, linesDigest string, cncf map[string]bool) (map[string]string, *CohortInfo, error) {
	f, err := ParseCohort(raw)
	if err != nil {
		return nil, nil, err
	}
	if f.LinesDigest != linesDigest {
		return nil, nil, nil
	}
	for _, p := range f.Projects {
		if !cncf[p] {
			return nil, nil, nil
		}
	}
	groups := map[string]string{}
	for slug := range cncf {
		groups[slug] = CohortExpanded
	}
	for _, p := range f.Projects {
		groups[p] = ""
	}
	info := &CohortInfo{Digest: digestOf(raw), Pairs: f.Pairs, CatalogueOnly: []string{}}
	for _, c := range f.CatalogueOnly {
		groups[c.Project] = CohortCatalogueOnly
		info.CatalogueOnly = append(info.CatalogueOnly, c.Project)
	}
	return groups, info, nil
}
