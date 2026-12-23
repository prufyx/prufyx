// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package cncfcheck

import (
	"reflect"
	"testing"
)

// The records of the release notes section carry no evidence block and take no
// part in any end date the release freshness gate or the maintainer view reads:
// the ages of a pack with and without them are the same, and a pack with them
// loads and answers the lookup the scan uses.
func TestReleaseNotesAreNotFreshnessEvidence(t *testing.T) {
	read := func() (age, entries, rules any) {
		a, err := EmbeddedEvidenceAge()
		if err != nil {
			t.Fatal(err)
		}
		e, err := EmbeddedEvidenceEntries()
		if err != nil {
			t.Fatal(err)
		}
		r, err := EmbeddedKnowledgeAge()
		if err != nil {
			t.Fatal(err)
		}
		return a, e, r
	}
	restore, err := UseSyntheticRecords(nil, nil, SyntheticRecords{})
	if err != nil {
		t.Fatal(err)
	}
	wantAge, wantEntries, wantRules := read()
	restore()
	restore, err = UseSyntheticRecords(nil, nil, SyntheticRecords{ReleaseNotes: aerakiNotes(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	gotAge, gotEntries, gotRules := read()
	if !reflect.DeepEqual(wantAge, gotAge) || !reflect.DeepEqual(wantEntries, gotEntries) || !reflect.DeepEqual(wantRules, gotRules) {
		t.Fatal("a release notes record changed an end date the freshness gate reads")
	}
	k, err := LoadScanKnowledge()
	if err != nil {
		t.Fatal(err)
	}
	if record, ok := k.ReleaseNotesFor(notesAeraki); !ok || len(record.Releases) != 3 {
		t.Fatalf("lookup: %+v %v", record, ok)
	}
	if _, ok := k.ReleaseNotesFor(notesHarbor); ok {
		t.Fatal("a record that is not in the section")
	}
}

// A pack of the section with a record beside a record of the same component is
// refused whole.
func TestReleaseNotesBesideRecordsRefusedBySyntheticPack(t *testing.T) {
	restore, err := UseSyntheticRecords(nil, nil, SyntheticRecords{
		ServedAPIs:   extServedSection("1.29", "v1 ConfigMap"),
		ReleaseNotes: notesSection(t, notesRecord(notesKubernetes, "2026-12-23", "2027-01-22", "1.30.0")),
	})
	if err == nil {
		restore()
		t.Fatal("a record beside the served-API lists of its component was admitted")
	}
}
