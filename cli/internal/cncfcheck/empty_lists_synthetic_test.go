// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package cncfcheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/communityidentity"
)

// With the community identity list and the release notes section both empty,
// the exported package holds nothing of either kind: no target of a listed
// project, no notes-only mark, no notes member in any target. The test holds no
// digest of the data, so a data change cannot break it. The detector is shown
// to see a trace when one entry is added to either list.

// listsTraces names every trace of the identity list or the notes section in
// an exported package: a target of a listed project, a notes-only mark on an
// index entry, a release notes member in a target.
func listsTraces(t *testing.T, index ExternalTarget, targets []ExternalTarget) []string {
	t.Helper()
	var traces []string
	var doc struct {
		Projects []struct {
			Project   string `json:"project"`
			NotesOnly bool   `json:"notesOnly"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(index.Bytes, &doc); err != nil {
		t.Fatal(err)
	}
	for _, entry := range doc.Projects {
		if entry.NotesOnly {
			traces = append(traces, "index: notes-only mark on "+entry.Project)
		}
		if communityidentity.IsListed(entry.Project) {
			traces = append(traces, "index: entry of the listed project "+entry.Project)
		}
	}
	for _, target := range targets {
		if project, ok := ProjectFromTargetPath(target.Path); ok && communityidentity.IsListed(project) {
			traces = append(traces, "path of the listed project "+project)
		}
		if bytes.Contains(target.Bytes, []byte(`"releaseNotes"`)) {
			traces = append(traces, "release notes member in "+target.Path)
		}
	}
	if bytes.Contains(index.Bytes, []byte("releaseNotes")) {
		traces = append(traces, "index names release notes")
	}
	return traces
}

func TestEmptyListsAddNothingToTheExportedPackage(t *testing.T) {
	// The shipped data: both lists empty.
	index, targets, err := BuildEmbeddedExternalTargets("5", nil)
	if err != nil {
		t.Fatal(err)
	}
	if traces := listsTraces(t, index, targets); len(traces) != 0 {
		t.Fatalf("empty lists left traces in the package: %v", traces)
	}
	// The same export for a client that reads the notes: still nothing.
	index, targets, _, err = BuildEmbeddedExternalTargetsPinned("5", nil, ReleaseNotesFloor)
	if err != nil {
		t.Fatal(err)
	}
	if traces := listsTraces(t, index, targets); len(traces) != 0 {
		t.Fatalf("empty lists left traces in the package of a client that reads notes: %v", traces)
	}
}

func TestListsTracesSeeOneEntryOfEitherList(t *testing.T) {
	// One release notes record.
	b := recordsBase(t, recordSections{ReleaseNotes: aerakiNotes(t)})
	index, targetsByProject := splitAt(t, b, "7")
	var targets []ExternalTarget
	for project, raw := range targetsByProject {
		targets = append(targets, ExternalTarget{Path: ProjectTargetPath(project), Bytes: raw})
	}
	traces := listsTraces(t, index, targets)
	if len(traces) == 0 || !strings.Contains(strings.Join(traces, ";"), "release notes member") {
		t.Fatalf("one notes record left no trace: %v", traces)
	}
	// One listed project: its path is a trace.
	row := mustIdentityRow(t, "kube", "state-metrics")
	list, err := communityidentity.NewList([]communityidentity.Identity{row})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(communityidentity.Use(list))
	listed := []ExternalTarget{{Path: ProjectTargetPath(row.Slug), Bytes: []byte("{}")}}
	if traces := listsTraces(t, ExternalTarget{Path: "index", Bytes: []byte(`{"projects":[]}`)}, listed); len(traces) != 1 {
		t.Fatalf("one listed project left traces %v", traces)
	}
}
