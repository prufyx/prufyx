// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"fmt"
	"sort"
	"strings"
)

// FamilyServedAPI is the family whose sole decision of a pair is shown in its
// own form (k8s served-API), apart from A/B.
const FamilyServedAPI = "kubernetes.removed_served_gvk"

// Groups of the forms table.
const (
	GroupFleet         = "fleet"
	GroupCommunity     = "community"
	GroupCatalogueOnly = "catalogue-only"
	GroupExpanded      = "expanded"
)

// Forms counts pairs by form. Every pair is counted once, under its strongest
// form, in this order: AB > K8s > S > L > U > G. Only AB is called decided. L is
// listed, not judged: the changelog family names the change, no verdict. U is
// declared unknown, with a reason and a next action derived from a public
// machine source: not decided, never added to AB. G is no statement.
type Forms struct {
	AB  int `json:"ab"`
	K8s int `json:"k8s"`
	S   int `json:"s"`
	L   int `json:"l"`
	U   int `json:"u"`
	G   int `json:"g"`
}

func (f Forms) total() int { return f.AB + f.K8s + f.S + f.L + f.U + f.G }

// answered reports whether any pair has an answer of some form. A declared
// unknown is not an answer.
func (f Forms) answered() bool { return f.AB+f.K8s+f.S+f.L > 0 }

func (f *Forms) add(o Forms) {
	f.AB += o.AB
	f.K8s += o.K8s
	f.S += o.S
	f.L += o.L
	f.U += o.U
	f.G += o.G
}

// FormsRow is one project's row.
type FormsRow struct {
	Project string `json:"project"`
	Group   string `json:"group"`
	Pairs   int    `json:"pairs"`
	Forms
	// UReason lists the distinct reasons and next actions of the row's U
	// pairs, from the closed lists; empty without a U pair.
	UReason string `json:"uReason,omitempty"`
	// GapReason is a typed reason derived from the project row; empty when
	// the project has no gap.
	GapReason string `json:"gapReason,omitempty"`
}

// FormsGroup totals one group per form. There is no total over the groups.
type FormsGroup struct {
	Projects           int `json:"projects"`
	Pairs              int `json:"pairs"`
	ProjectsWithAnswer int `json:"projectsWithAnswer"`
	Forms
}

// FormsTable is the by-form view of a report: one row per project.
type FormsTable struct {
	Rows      []FormsRow `json:"rows"`
	Fleet     FormsGroup `json:"fleet"`
	Community FormsGroup `json:"community"`
	// CatalogueOnly and Expanded are present only when the fixed cohort
	// applies and the group has a project.
	CatalogueOnly *FormsGroup `json:"catalogueOnly,omitempty"`
	Expanded      *FormsGroup `json:"expandedCohort,omitempty"`
}

// Typed gap reasons of the forms table.
const (
	GapReasonNoRule   = "NO_RULE_OR_ATTESTATION"
	GapReasonNotWhole = "NOT_DECIDED_FOR_THIS_PAIR"
)

// FormOf returns the form of one pair; an unknown status, a changelog mark on
// a pair that is not a gap, or a declared mark on a pair that is not a plain
// gap is an error.
func FormOf(p Pair) (string, error) {
	switch p.Status {
	case StatusA, StatusB:
		if p.Changelog || p.Declared != nil {
			return "", fmt.Errorf("pair %s->%s: changelog or declared mark on status %s", p.From, p.To, p.Status)
		}
		if len(p.Families) == 1 && p.Families[0] == FamilyServedAPI {
			return "k8s", nil
		}
		return "ab", nil
	case StatusS:
		if p.Changelog || p.Declared != nil {
			return "", fmt.Errorf("pair %s->%s: changelog or declared mark on status S", p.From, p.To)
		}
		return "s", nil
	case StatusG:
		switch {
		case p.Changelog && p.Declared != nil:
			return "", fmt.Errorf("pair %s->%s: both a changelog and a declared mark", p.From, p.To)
		case p.Changelog:
			return "l", nil
		case p.Declared != nil:
			if p.Declared.Reason == "" || p.Declared.NextAction == "" {
				return "", fmt.Errorf("pair %s->%s: declared mark without a reason or next action", p.From, p.To)
			}
			return "u", nil
		}
		return "g", nil
	}
	return "", fmt.Errorf("pair %s->%s: unknown status %q", p.From, p.To, p.Status)
}

// groupOf is the forms group of a report row.
func groupOf(p Project) string {
	switch {
	case p.Catalog == CatalogCommunity:
		return GroupCommunity
	case p.Cohort == CohortCatalogueOnly:
		return GroupCatalogueOnly
	case p.Cohort == CohortExpanded:
		return GroupExpanded
	}
	return GroupFleet
}

// FormsOf builds the forms table from a report. It fails closed on a pair it
// cannot classify and on a project name that could break a table row.
func FormsOf(r Report) (FormsTable, error) {
	t := FormsTable{Rows: make([]FormsRow, 0, len(r.Projects))}
	for _, p := range r.Projects {
		if p.Project == "" || strings.ContainsAny(p.Project, "|\n\r") {
			return FormsTable{}, fmt.Errorf("forms: unusable project name %q", p.Project)
		}
		if p.Cohort != "" && p.Cohort != CohortCatalogueOnly && p.Cohort != CohortExpanded {
			return FormsTable{}, fmt.Errorf("forms: project %q: unknown cohort group %q", p.Project, p.Cohort)
		}
		row := FormsRow{Project: p.Project, Group: groupOf(p), Pairs: len(p.Pairs)}
		reasons := map[string]bool{}
		for _, pr := range p.Pairs {
			f, err := FormOf(pr)
			if err != nil {
				return FormsTable{}, fmt.Errorf("forms: project %q: %w", p.Project, err)
			}
			switch f {
			case "ab":
				row.AB++
			case "k8s":
				row.K8s++
			case "s":
				row.S++
			case "l":
				row.L++
			case "u":
				row.U++
				reasons[pr.Declared.Reason+" (next: "+pr.Declared.NextAction+")"] = true
			default:
				row.G++
			}
		}
		if len(reasons) > 0 {
			list := make([]string, 0, len(reasons))
			for k := range reasons {
				list = append(list, k)
			}
			sort.Strings(list)
			row.UReason = strings.Join(list, "; ")
		}
		if row.G > 0 {
			row.GapReason = GapReasonNotWhole
			if !p.Covered {
				row.GapReason = GapReasonNoRule
			}
		}
		var g *FormsGroup
		switch row.Group {
		case GroupCommunity:
			g = &t.Community
		case GroupCatalogueOnly:
			if t.CatalogueOnly == nil {
				t.CatalogueOnly = &FormsGroup{}
			}
			g = t.CatalogueOnly
		case GroupExpanded:
			if t.Expanded == nil {
				t.Expanded = &FormsGroup{}
			}
			g = t.Expanded
		default:
			g = &t.Fleet
		}
		g.Projects++
		g.Pairs += row.Pairs
		g.Forms.add(row.Forms)
		if row.Forms.answered() {
			g.ProjectsWithAnswer++
		}
		t.Rows = append(t.Rows, row)
	}
	return t, nil
}

// formsGroupLabels names each group in the table, in the order the rows are
// printed, with the suffix of a project name in that group.
var formsGroupLabels = []struct{ group, label, suffix string }{
	{GroupFleet, "release-line fleet", ""},
	{GroupExpanded, "expanded cohort, outside the fixed cohort", " (expanded cohort)"},
	{GroupCatalogueOnly, "catalogue-only, no install upgrade surface", " (catalogue-only)"},
	{GroupCommunity, "community, outside the release-line fleet", " (community)"},
}

// renderFormsTable renders the per-project table: fleet rows first, then the
// expanded cohort, the catalogue-only projects and the community group, each
// marked. It has no total row.
func renderFormsTable(t FormsTable) string {
	var b strings.Builder
	b.WriteString("| Project | Group | Upgrades | A/B decided | k8s served-API | S exact-pair rule | L listed, not judged | U declared unknown, with reason | G no statement | U reason and next action | G reason |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, gl := range formsGroupLabels {
		for _, r := range t.Rows {
			if r.Group != gl.group {
				continue
			}
			ureason, reason := "-", "-"
			if r.UReason != "" {
				ureason = r.UReason
			}
			if r.GapReason != "" {
				reason = r.GapReason
			}
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %d | %d | %d | %s | %s |\n", r.Project+gl.suffix, gl.label, r.Pairs, r.AB, r.K8s, r.S, r.L, r.U, r.G, ureason, reason)
		}
	}
	return b.String()
}
