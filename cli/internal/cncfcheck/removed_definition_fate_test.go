// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
)

const fateSuffix = ".removed_definition_fate"

// The removed-definition fate fact is generated for every project of the
// reviewed custom-resource table, beside its version set: a closed enum of
// the two tokens, bound to the project's component. The hand-written part of
// the registry holds none.
func TestRemovedDefinitionFateIsGeneratedForEveryTableProject(t *testing.T) {
	compiled := map[string]constraintengine.FactDefinition{}
	for _, d := range compiledDefinitions() {
		compiled[d.ID] = d
	}
	for _, p := range customresources.Projects() {
		id := "component." + p.FactProject + fateSuffix
		d, ok := compiled[id]
		if !ok {
			t.Fatalf("%s: no definition %s", p.Slug, id)
		}
		if d.Type != constraintengine.FactEnum || d.Component != p.Component || !slices.Equal(d.EnumTokens, []string{"deleted", "kept"}) {
			t.Fatalf("%s: %+v", id, d)
		}
		if _, ok := compiled[p.FactID()]; !ok {
			t.Fatalf("%s: no version set fact", p.Slug)
		}
	}
	generated := map[string]bool{}
	for _, d := range customResourceVersionDefinitions() {
		generated[d.ID] = true
	}
	n := 0
	for _, d := range compiledDefinitions() {
		if strings.HasSuffix(d.ID, fateSuffix) {
			n++
			if !generated[d.ID] {
				t.Fatalf("%s is not generated from the custom-resource table", d.ID)
			}
		}
	}
	if n != len(customresources.Projects()) {
		t.Fatalf("%d fate definitions for %d projects", n, len(customresources.Projects()))
	}
	// No hand row: the packaged list outside the generated tail has none.
	hand := 0
	for _, d := range packagedDefinitions() {
		if !generated[d.ID] && strings.HasSuffix(d.ID, fateSuffix) {
			hand++
		}
	}
	if hand != 0 {
		t.Fatalf("%d hand-written fate definitions", hand)
	}
}

// The registry compiled for a table file (the gate's route for a table
// change) holds the same fate definitions as the embedded table's.
func TestRemovedDefinitionFateInTableDefinitions(t *testing.T) {
	projects := customresources.Projects()
	got := map[string]constraintengine.FactDefinition{}
	for _, d := range TableDefinitions(projects) {
		got[d.ID] = d
	}
	for _, d := range compiledDefinitions() {
		if !strings.HasSuffix(d.ID, fateSuffix) {
			continue
		}
		g, ok := got[d.ID]
		if !ok || g.Type != d.Type || g.Component != d.Component || !slices.Equal(g.EnumTokens, d.EnumTokens) {
			t.Fatalf("%s: table definition %+v, compiled %+v", d.ID, g, d)
		}
	}
	// A project removed from the table loses both facts.
	for _, d := range TableDefinitions(projects[1:]) {
		if d.ID == "component."+projects[0].FactProject+fateSuffix || d.ID == projects[0].FactID() {
			t.Fatalf("%s is still defined without its project", d.ID)
		}
	}
}

// The custom-resource version set facts keep being read as such: the fate
// fact is not a version set, and ReadsCustomResourceVersions does not take it
// for one.
func TestFateFactIsNotAVersionSet(t *testing.T) {
	if customResourceVersionsFact("component.openyurt" + fateSuffix) {
		t.Fatal("the fate fact is taken for a version set")
	}
}
