// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"testing"
)

// An entry marked as holding release notes alone, for a community project this
// build does not know: the mark needs the records level like any other, and it
// proves nothing, because the target is never read. The entry therefore ends
// the feed like any other target and does not take the exemption a known
// project's marked target takes (where the target check compares the mark with
// the bytes).
func TestNotesOnlyMarkOfAnUnknownProjectDoesNotExemptItsEnd(t *testing.T) {
	t.Parallel()
	f := newFutureFixture(t)
	body := f.body(t, nil)
	const lapsed = "2000-01-01T23:59:59Z"
	marked := f.entry(unknownCommunitySlug, body)
	marked.Records, marked.NotesOnly, marked.EvidenceExpiresAt = true, true, lapsed
	parsed, err := parseExternalIndex(f.index(t, marked), &f.base)
	if err != nil {
		t.Fatalf("the marked entry of an unknown project is refused: %v", err)
	}
	if got, _ := parsed.Admission(); got.EvidenceExpiresAt != lapsed {
		t.Fatalf("the feed ends %s, want %s: the unread mark exempted the entry", got.EvidenceExpiresAt, lapsed)
	}
	// Without the mark the entry ends the feed in the same way.
	plain := f.entry(unknownCommunitySlug, body)
	plain.Records, plain.EvidenceExpiresAt = true, lapsed
	parsedPlain, err := parseExternalIndex(f.index(t, plain), &f.base)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := parsedPlain.Admission(); got.EvidenceExpiresAt != lapsed {
		t.Fatalf("an unmarked entry ends the feed %s, want %s", got.EvidenceExpiresAt, lapsed)
	}
	// A mark without the records level is refused for an unknown project too.
	bare := f.entry(unknownCommunitySlug, body)
	bare.NotesOnly = true
	if _, err := parseExternalIndex(f.index(t, bare), &f.base); err == nil {
		t.Fatal("a mark without the records level was admitted")
	}
	// The target stays unread.
	if _, err := AdmitExternalProjectTarget(parsed, unknownCommunitySlug, body); !errors.Is(err, ErrUnreadableTarget) {
		t.Fatalf("admission of the unknown project: %v", err)
	}
}

// Two publisher rules meet in one release: a community project the oldest
// supported client does not know is left out, and release notes records are
// left out while that client is below the notes floor. Both hold together and
// are counted apart; a project that falls under both is left out once and
// counted once, as a community project.

const (
	testNotesFloorAbove = "v0.6.0" // above testRowClient: the notes are left out
	testNotesFloorBelow = "v0.3.0" // below testRowClient: the notes ship
)

// notesCommunityBundle is the shipped pack without any community record, plus
// entries of community projects and a release notes section.
func notesCommunityBundle(t *testing.T, notes json.RawMessage, entries ...Entry) bundle {
	t.Helper()
	pack := plainShippedRulePack(t)
	pack.Entries = append(pack.Entries, entries...)
	sort.SliceStable(pack.Entries, func(i, j int) bool { return ruleID(t, pack.Entries[i]) < ruleID(t, pack.Entries[j]) })
	pack.ReleaseNotes = notes
	schema, err := requiredPackSchema(pack)
	if err != nil {
		t.Fatal(err)
	}
	pack.Schema = schema
	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	b, err := assembleWith(raw, compiledDefinitions())
	if err != nil {
		t.Fatalf("pack with release notes and a community project refused: %v", err)
	}
	return b
}

func carriesNotes(targets []ExternalTarget) bool {
	for _, target := range targets {
		if bytes.Contains(target.Bytes, []byte(`"releaseNotes"`)) {
			return true
		}
	}
	return false
}

func hasTarget(targets []ExternalTarget, slug string) bool {
	for _, target := range targets {
		if target.Path == ProjectTargetPath(slug) {
			return true
		}
	}
	return false
}

// One target of each kind in one release: both are left out, each counted in
// its own figure.
func TestCommunityAndNotesRulesHoldTogether(t *testing.T) {
	t.Parallel()
	notes := aerakiNotes(t)
	b := notesCommunityBundle(t, notes, communityEntry())
	row := shippedKnownTo(t, communitySlug)
	p := clientPolicy(testRowClient, row...)
	p.notesFloor = testNotesFloorAbove
	index, targets, err := buildWith(t, b, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.communityLeftOut) != 1 || p.communityLeftOut[0] != communitySlug {
		t.Fatalf("community left out %v, want [%s]", p.communityLeftOut, communitySlug)
	}
	if p.notesLeftOut != 1 {
		t.Fatalf("release notes left out %d, want 1", p.notesLeftOut)
	}
	if hasTarget(targets, communitySlug) || hasTarget(targets, "aeraki-mesh") || carriesNotes(targets) {
		t.Fatal("a target of the left out kinds is shipped")
	}
	if v, _ := ExternalIndexMinClient(index.Bytes); v == testNotesFloorAbove || v == testNotesFloorBelow {
		t.Fatalf("a package without release notes names the notes floor %q", v)
	}
	// Control: when the notes ship, only the community project stays out, the
	// notes are not counted, and the index names the notes floor.
	p = clientPolicy(testRowClient, row...)
	p.notesFloor = testNotesFloorBelow
	index, targets, err = buildWith(t, b, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.communityLeftOut) != 1 || p.notesLeftOut != 0 || !hasTarget(targets, "aeraki-mesh") || hasTarget(targets, communitySlug) {
		t.Fatalf("community %v, notes %d, notes target %v", p.communityLeftOut, p.notesLeftOut, hasTarget(targets, "aeraki-mesh"))
	}
	if v, _ := ExternalIndexMinClient(index.Bytes); v != testNotesFloorBelow {
		t.Fatalf("the index names %q, want %q", v, testNotesFloorBelow)
	}
}

// A listed community project whose target holds only release notes: left out
// once, counted once (as a community project), never shipped.
func TestCommunityProjectWithOnlyNotesIsLeftOutOnce(t *testing.T) {
	t.Parallel()
	notes := notesSection(t, notesRecord(communityComponent, "2026-12-23", "2027-01-22", "1.2.0", "1.3.0"))
	b := notesCommunityBundle(t, notes)
	if !b.isCommunity(communitySlug) {
		t.Fatalf("the compiled table does not list the community project %s", communitySlug)
	}
	// A release notes record is not data a check can use: the project stays
	// one without data and every check refuses it as unknown.
	if b.communityHasData(communitySlug) || b.hasCheckableProject(communitySlug) {
		t.Fatal("a release notes record made a community project checkable")
	}
	// Unknown to the client, and the notes are below their floor.
	p := clientPolicy(testRowClient, shippedKnownTo(t, communitySlug)...)
	p.notesFloor = testNotesFloorAbove
	index, targets, err := buildWith(t, b, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.communityLeftOut) != 1 || p.communityLeftOut[0] != communitySlug || p.notesLeftOut != 0 {
		t.Fatalf("community left out %v, notes counted %d: want [%s] and 0", p.communityLeftOut, p.notesLeftOut, communitySlug)
	}
	if _, ok := indexProjects(t, index)[communitySlug]; ok || hasTarget(targets, communitySlug) || carriesNotes(targets) {
		t.Fatal("the project or its notes are shipped")
	}
	// Unknown to the client, and the notes would ship: still left out, still once.
	p = clientPolicy(testRowClient, shippedKnownTo(t, communitySlug)...)
	p.notesFloor = testNotesFloorBelow
	index, targets, err = buildWith(t, b, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.communityLeftOut) != 1 || p.notesLeftOut != 0 || hasTarget(targets, communitySlug) || carriesNotes(targets) {
		t.Fatalf("community left out %v, notes counted %d, shipped %v", p.communityLeftOut, p.notesLeftOut, carriesNotes(targets))
	}
	if v, _ := ExternalIndexMinClient(index.Bytes); v == testNotesFloorAbove || v == testNotesFloorBelow {
		t.Fatalf("a package without release notes names the notes floor %q", v)
	}
	// Known to the client, and the notes are below their floor: the target is
	// left out by the notes rule, counted once as a notes record.
	p = clientPolicy(testRowClient, append(shippedKnownTo(t), communitySlug)...)
	p.notesFloor = testNotesFloorAbove
	_, targets, err = buildWith(t, b, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.communityLeftOut) != 0 || p.notesLeftOut != 1 || hasTarget(targets, communitySlug) || carriesNotes(targets) {
		t.Fatalf("community left out %v, notes counted %d", p.communityLeftOut, p.notesLeftOut)
	}
	// Known to the client, and the notes ship: the target is shipped with them.
	p = clientPolicy(testRowClient, append(shippedKnownTo(t), communitySlug)...)
	p.notesFloor = testNotesFloorBelow
	_, targets, err = buildWith(t, b, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.communityLeftOut) != 0 || p.notesLeftOut != 0 || !hasTarget(targets, communitySlug) || !carriesNotes(targets) {
		t.Fatalf("community left out %v, notes counted %d", p.communityLeftOut, p.notesLeftOut)
	}
}
