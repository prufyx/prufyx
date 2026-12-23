// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
)

const notesRepoURL = "https://github.com/example/widget"

func notesSha(c byte) string { return strings.Repeat(string(c), 40) }

func notesRecordOf(versions ...string) relnotes.Record {
	r := relnotes.Record{Component: "pkg:github/example/widget", Repository: notesRepoURL, Derivation: relnotes.Derivation, ReadAt: "2026-12-23", ValidUntil: "2027-01-22"}
	for i, v := range versions {
		r.Releases = append(r.Releases, relnotes.Release{Version: v, Tag: "v" + v, Commit: notesSha(byte('a' + i)), Text: relnotes.TextNone})
	}
	return r
}

func notesTags(versions ...string) []extract.Tag {
	var out []extract.Tag
	for i, v := range versions {
		out = append(out, extract.Tag{Name: "v" + v, Commit: notesSha(byte('a' + i))})
	}
	return out
}

// notesPack loads a pack holding the section.
func notesPack(t *testing.T, records ...relnotes.Record) *loadedPack {
	t.Helper()
	section, err := relnotes.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"` + relnotes.PackMember + `":` + string(section) + `}`)
	loaded, order, err := loadRecords(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &loadedPack{Spec: PackSpec{Name: "cncf", Records: true}, Present: true, Raw: raw, Members: map[string]json.RawMessage{relnotes.PackMember: section}, Records: loaded, RecordOrder: order}
}

func notesChange(t *testing.T, rec relnotes.Record) *Change {
	t.Helper()
	empty := &loadedPack{Spec: PackSpec{Name: "cncf", Records: true}, Present: true, Members: map[string]json.RawMessage{}, Records: map[string]*record{}}
	changes := diffRecords(empty, notesPack(t, rec), sectionNotes)
	if len(changes) != 1 {
		t.Fatalf("%d changes", len(changes))
	}
	if err := notesPre(changes[0], time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	return changes[0]
}

func decideNotes(t *testing.T, src Source, rec relnotes.Record) *Change {
	t.Helper()
	c := notesChange(t, rec)
	rederiveNotes(Options{Source: src}, []*Change{c})
	return c
}

// The record is admitted when every tag exists at the stated commit and no
// final release between the oldest and newest is missing, and says what was
// not derived.
func TestNotesRecordAdmittedOnlyWhenGitMatches(t *testing.T) {
	t.Parallel()
	record := notesRecordOf("1.2.0", "1.3.0", "1.4.0")
	c := decideNotes(t, &servedFake{tags: notesTags("1.2.0", "1.3.0", "1.4.0", "0.9.0", "2.0.0")}, record)
	if !c.OK || c.Proof != ProofGitTags || c.Class != ClassLoosening {
		t.Fatalf("matching git: %+v", c)
	}
	digest, err := relnotes.RecordDigest(record)
	if err != nil {
		t.Fatal(err)
	}
	text := c.proofText()
	for _, want := range []string{"stated and not derived", "text, digest and date", digest} {
		if !strings.Contains(text, want) {
			t.Errorf("proof text %q lacks %q", text, want)
		}
	}
	cases := []struct {
		name string
		src  *servedFake
		rec  relnotes.Record
		want string
	}{
		{"tag missing", &servedFake{tags: notesTags("1.2.0", "1.3.0")}, record, "is not in the tags"},
		{"commit differs", &servedFake{tags: append(notesTags("1.2.0", "1.3.0"), extract.Tag{Name: "v1.4.0", Commit: notesSha('f')})}, record, "points at"},
		{"short commit in the list", &servedFake{tags: append(notesTags("1.2.0", "1.3.0"), extract.Tag{Name: "v1.4.0", Commit: "abc"})}, record, "no full commit"},
		{"a release between is left out", &servedFake{tags: append(notesTags("1.2.0", "1.3.0", "1.4.0"), extract.Tag{Name: "1.3.1", Commit: notesSha('9')})}, record, "leaves out"},
		{"tag listed twice at two commits", &servedFake{tags: append(notesTags("1.2.0", "1.3.0", "1.4.0"), extract.Tag{Name: "v1.3.0", Commit: notesSha('9')})}, record, "two commits"},
		{"a version tagged twice at two commits", &servedFake{tags: append(notesTags("1.2.0", "1.3.0", "1.4.0"), extract.Tag{Name: "1.3.0", Commit: notesSha('9')})}, record, "tagged twice"},
		{"tags cannot be listed", &servedFake{tagsErr: errors.New("boom")}, record, "cannot be listed"},
		{"a spelling the gate does not read", &servedFake{tags: notesTags("1.2.0", "1.3.0", "1.4.0")}, withTag(record, 1, "release-1.3.0"), "gate reads no other spelling"},
	}
	for _, tc := range cases {
		c := decideNotes(t, tc.src, tc.rec)
		if c.OK || c.Proof != "" || !strings.Contains(c.Detail, tc.want) {
			t.Errorf("%s: ok %v proof %q detail %q", tc.name, c.OK, c.Proof, c.Detail)
		}
	}
	// No upstream configured: refused, never admitted.
	c = notesChange(t, record)
	rederiveNotes(Options{}, []*Change{c})
	if c.OK {
		t.Fatal("admitted with no source")
	}
}

func withTag(r relnotes.Record, i int, tag string) relnotes.Record {
	r.Releases = append([]relnotes.Release{}, r.Releases...)
	r.Releases[i].Tag = tag
	return r
}

// One upstream failure is final for the repository within the pass and no
// record of it is admitted.
func TestNotesTagListIsReadOncePerRepository(t *testing.T) {
	t.Parallel()
	src := &servedFake{tags: notesTags("1.2.0", "1.3.0")}
	a, b := notesChange(t, notesRecordOf("1.2.0", "1.3.0")), notesChange(t, notesRecordOf("1.2.0"))
	rederiveNotes(Options{Source: src}, []*Change{a, b})
	if !a.OK || !b.OK || src.tagReads != 1 {
		t.Fatalf("ok %v %v, tag reads %d", a.OK, b.OK, src.tagReads)
	}
	bad := &servedFake{tagsErr: errors.New("down")}
	a, b = notesChange(t, notesRecordOf("1.2.0", "1.3.0")), notesChange(t, notesRecordOf("1.2.0"))
	rederiveNotes(Options{Source: bad}, []*Change{a, b})
	if a.OK || b.OK || bad.tagReads != 1 {
		t.Fatalf("ok %v %v, tag reads %d", a.OK, b.OK, bad.tagReads)
	}
}

// Classes: a new record and every edit loosen, a removal tightens, and an
// earlier end date is not tightening.
func TestNotesChangeClasses(t *testing.T) {
	t.Parallel()
	with := notesPack(t, notesRecordOf("1.2.0", "1.3.0"))
	without := &loadedPack{Spec: PackSpec{Name: "cncf", Records: true}, Present: true, Members: map[string]json.RawMessage{}, Records: map[string]*record{}}
	one := func(base, head *loadedPack) *Change {
		t.Helper()
		changes := diffRecords(base, head, sectionNotes)
		if len(changes) != 1 {
			t.Fatalf("%d changes", len(changes))
		}
		return changes[0]
	}
	if c := one(with, without); c.Class != ClassTightening || c.Kinds[0] != KindRemove {
		t.Fatalf("removal: %+v", c)
	}
	if c := one(without, with); c.Class != ClassLoosening || c.Kinds[0] != KindNew || c.Basis != BasisStated {
		t.Fatalf("new: %+v", c)
	}
	earlier := notesRecordOf("1.2.0", "1.3.0")
	earlier.ValidUntil = "2027-01-21"
	earlier.ReadAt = "2026-12-22"
	if c := one(with, notesPack(t, earlier)); c.Class != ClassLoosening || c.Kinds[0] != KindModify {
		t.Fatalf("an earlier end date: %+v", c)
	}
	more := notesRecordOf("1.2.0", "1.3.0", "1.4.0")
	if c := one(with, notesPack(t, more)); c.Class != ClassLoosening {
		t.Fatalf("a new release: %+v", c)
	}
	if !recordSection(PackSpec{Records: true}, sectionNotes) || recordSection(PackSpec{}, sectionNotes) {
		t.Fatal("releaseNotes is a record section of a pack with records only")
	}
}

// The record the gate cannot read is refused whole: the pack does not load.
func TestNotesSectionTheGateCannotReadFailsToLoad(t *testing.T) {
	t.Parallel()
	for name, section := range map[string]string{
		"unknown field": `[{"component":"pkg:github/example/widget","extra":1}]`,
		"empty record":  `[{}]`,
		"not a list":    `{}`,
	} {
		if _, _, err := loadRecords([]byte(`{"` + relnotes.PackMember + `":` + section + `}`)); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	// Two records of one component are refused by the section.
	one := notesRecordOf("1.2.0")
	section, err := json.Marshal([]relnotes.Record{one, one})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadRecords([]byte(`{"` + relnotes.PackMember + `":` + string(section) + `}`)); err == nil {
		t.Error("two records of one component loaded")
	}
}

// The record digest the summary names is the exported one (its value is fixed
// in the relnotes package tests) and is printed in full.
func TestNotesProofNamesTheFixedRecordDigest(t *testing.T) {
	t.Parallel()
	r := relnotes.Record{
		Component: "pkg:github/example/widget", Repository: notesRepoURL, Derivation: relnotes.Derivation, ReadAt: "2026-12-23", ValidUntil: "2027-01-22",
		Releases: []relnotes.Release{
			{Version: "1.2.0", Tag: "v1.2.0", Commit: strings.Repeat("a", 40), Text: relnotes.TextNone},
			{Version: "1.3.0", Tag: "v1.3.0", Commit: strings.Repeat("b", 40), Text: relnotes.TextPresent, TextDigest: "sha256:" + strings.Repeat("c", 64)},
		},
	}
	digest, err := relnotes.RecordDigest(r)
	if err != nil {
		t.Fatal(err)
	}
	if got := NotesProofText(&r); !strings.Contains(got, digest) || !strings.Contains(got, "stated and not derived") {
		t.Fatalf("proof text %q", got)
	}
}

// The read date is held to the gate's own clock, as the derivation time of a
// mechanical change is: a record read after the gate's day, or more than a day
// before it, is refused; the 30-day window to validUntil is the parser's, and a
// record with another window does not load at all.
func TestNotesReadDateAndWindow(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	at := func(readAt, validUntil string) relnotes.Record {
		r := notesRecordOf("1.2.0")
		r.ReadAt, r.ValidUntil = readAt, validUntil
		return r
	}
	for name, tc := range map[string]struct {
		record relnotes.Record
		ok     bool
	}{
		"read today":          {at("2026-12-23", "2027-01-22"), true},
		"read yesterday":      {at("2026-12-22", "2027-01-21"), true},
		"read tomorrow":       {at("2026-12-24", "2027-01-23"), false},
		"read next year":      {at("2027-12-23", "2028-01-22"), false},
		"read three days ago": {at("2026-12-20", "2027-01-19"), false},
	} {
		err := notesPre(notesChangeAt(t, tc.record), now)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	// At the edge of the clock skew, as for a derivation time.
	late := time.Date(2026, 12, 23, 23, 57, 0, 0, time.UTC)
	if err := notesPre(notesChangeAt(t, at("2026-12-24", "2027-01-23")), late); err != nil {
		t.Errorf("within the clock skew: %v", err)
	}
	// A window the parser does not know does not load.
	for name, until := range map[string]string{"29 days": "2027-01-21", "31 days": "2027-01-23", "before the read": "2026-12-01"} {
		raw, err := json.Marshal([]relnotes.Record{at("2026-12-23", until)})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadRecords([]byte(`{"` + relnotes.PackMember + `":` + string(raw) + `}`)); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

// notesChangeAt is a new-record change of the record, without the checks of
// notesPre, so a test can run them itself.
func notesChangeAt(t *testing.T, rec relnotes.Record) *Change {
	t.Helper()
	raw, err := json.Marshal([]relnotes.Record{rec})
	if err != nil {
		t.Fatal(err)
	}
	section := json.RawMessage(raw)
	loaded, order, err := loadRecords([]byte(`{"` + relnotes.PackMember + `":` + string(section) + `}`))
	if err != nil {
		// A record outside the window does not load: test it as a change of a
		// pack that did not parse it.
		t.Fatalf("the record does not load: %v", err)
	}
	empty := &loadedPack{Spec: PackSpec{Name: "cncf", Records: true}, Present: true, Members: map[string]json.RawMessage{}, Records: map[string]*record{}}
	head := &loadedPack{Spec: PackSpec{Name: "cncf", Records: true}, Present: true, Records: loaded, RecordOrder: order}
	changes := diffRecords(empty, head, sectionNotes)
	if len(changes) != 1 {
		t.Fatalf("%d changes", len(changes))
	}
	return changes[0]
}
