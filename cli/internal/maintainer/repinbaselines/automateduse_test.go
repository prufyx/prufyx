// SPDX-License-Identifier: AGPL-3.0-only

package repinbaselines

import (
	"strings"
	"testing"
)

// Design A2, B5: an entry may state, as an optional canonical field, the
// automated use it admits: the ids of the records an automated reattestation
// statement may renew on this entry's tag. The tests assume the field is
// Entry.AutomatedRecords ([]string), JSON "automatedRecords"; an entry
// without it keeps the digest it has today.
//
// PROVENANCE: synthetic entry (goodEntry); the record id below is invented.

const automatedRecordID = "path-policy.0123456789abcdef01234567"

// An entry without the field is unchanged: its canonical form and digest are
// byte-for-byte what they were before the field existed (green before and
// after).
func TestEntryWithoutAutomatedUseKeepsItsCanonicalFormAndDigest(t *testing.T) {
	want := "{\n  \"approval\": \"pr-15\",\n  \"commit\": \"" + strings.Repeat("a", 40) + "\",\n  \"decidedAt\": \"2026-10-05T10:00:00Z\",\n" +
		"  \"reason\": \"the project publishes v1.x as its stable line\",\n  \"repository\": \"example/proj\",\n  \"tag\": \"v1.3.0\"\n}\n"
	if got := string(goodEntry().Canonical()); got != want {
		t.Fatalf("canonical form changed:\n%s", got)
	}
}

// A file whose entry names the records it admits parses, keeps the list
// through Marshal and Parse, and has another digest than the same entry
// without it.
func TestParseAcceptsAnEntryThatNamesItsAutomatedRecords(t *testing.T) {
	raw := `{"schema":"` + Schema + `","entries":[{"approval":"pr-15","automatedRecords":["` + automatedRecordID + `"],"commit":"` + strings.Repeat("a", 40) +
		`","decidedAt":"2026-10-05T10:00:00Z","reason":"the project publishes v1.x as its stable line","repository":"example/proj","tag":"v1.3.0"}]}`
	f, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("an entry with automatedRecords is refused: %v", err)
	}
	if f.Entries[0].Digest() == goodEntry().Digest() {
		t.Fatal("the automated-use field is not part of the entry digest")
	}
	again, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(again), automatedRecordID) {
		t.Fatalf("Marshal dropped the field: %s", again)
	}
	if _, err := Parse(again); err != nil {
		t.Fatalf("round trip: %v", err)
	}
}
