// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// customResourceVersionDefinitions registers the custom-resource version
// set of every project of the reviewed custom-resource table, and of no
// other project. Members are group/version/Kind of the objects of the
// project's own API groups in the complete target apply set; a forbid_set_member
// rule over the set blocks on a listed version and passes only on a set
// declared complete.
//
// Beside each set the same projects get the removed-definition fate fact
// (projectDefinitions): generated here, never added row by row to the
// packaged list.
func customResourceVersionDefinitions() []constraintengine.FactDefinition {
	projects := customresources.Projects()
	out := make([]constraintengine.FactDefinition, 0, 2*len(projects))
	for _, p := range projects {
		out = append(out, projectDefinitions(p)...)
	}
	return out
}

// projectDefinitions are the generated facts of one table project: its
// custom-resource version set and its removed-definition fate (a closed enum
// of the two tokens the operator declares).
func projectDefinitions(p customresources.Project) []constraintengine.FactDefinition {
	return []constraintengine.FactDefinition{
		{ID: p.FactID(), Component: p.Component, Type: constraintengine.FactSet},
		{ID: p.FateFactID(), Component: p.Component, Type: constraintengine.FactEnum, EnumTokens: customresources.FateTokens()},
	}
}

// ReadsCustomResourceVersions reports whether a claim's rule reads a
// custom-resource version set. Passing such a rule only says that no version
// the published rules name is used. Only a line review of the target line
// (lineattest.FamilyCustomResourceVersions) shows that the published rules
// name every version the target release stops serving, and only scan reads
// one, for that family alone; so no check route may turn such a pass into
// exit 0. Any fact named
// component.<project>.custom_resource_versions_set counts, registered or not.
func ReadsCustomResourceVersions(claim constraintengine.Claim) bool {
	for _, fact := range claim.RequiredFacts {
		if customResourceVersionsFact(fact.FactID) {
			return true
		}
	}
	return false
}

func customResourceVersionsFact(id string) bool {
	project, ok := strings.CutPrefix(id, "component.")
	if !ok {
		return false
	}
	project, ok = strings.CutSuffix(project, ".custom_resource_versions_set")
	return ok && project != ""
}
