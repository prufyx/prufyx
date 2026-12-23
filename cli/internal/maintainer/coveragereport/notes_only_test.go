// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"encoding/json"
	"strings"
	"testing"
)

const notesOnlySection = `[{"component":"pkg:github/aeraki-mesh/aeraki","repository":"https://github.com/aeraki-mesh/aeraki","derivation":"release-notes-address/1","readAt":"2026-12-23","validUntil":"2027-01-22","releases":[{"version":"1.2.0","tag":"v1.2.0","commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","text":"none"}]}]`

// The notes-only figure is its own line: a pack with the section adds that
// number and changes no other one; a pack without it does not name it at all.
func TestNotesOnlyIsItsOwnFigure(t *testing.T) {
	rules := []string{relnotesSetRule("p.r", "1.8.2", "1.9.0", "")}
	plain := pack(rules, nil)
	with := []byte(strings.TrimSuffix(string(plain), "}") + `,"releaseNotes":` + notesOnlySection + `}`)
	input := func(raw []byte) Report {
		report, err := Compute(Input{Pack: raw, Lines: lines("prometheus", "1.8", "1.9"), Now: baselineNow})
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	before, after := input(plain), input(with)
	if before.NotesOnly != 0 || after.NotesOnly != 1 {
		t.Fatalf("notes only: %d without, %d with", before.NotesOnly, after.NotesOnly)
	}
	// Every other figure is byte-identical: only the pack digest and the
	// one own member differ.
	after.NotesOnly = 0
	after.Pack.Digest = before.Pack.Digest
	a, _ := json.Marshal(before)
	b, _ := json.Marshal(after)
	if string(a) != string(b) {
		t.Fatalf("a record changed another figure:\n%s\n%s", a, b)
	}
	if strings.Contains(string(a), "notesOnly") {
		t.Fatal("the member is named without a record")
	}
	if !strings.Contains(string(input(with).Markdown()), "Notes only") || strings.Contains(string(before.Markdown()), "Notes only") {
		t.Fatal("the own line is missing or shown without a record")
	}
	// A record the parser refuses fails the report, never counts.
	bad := []byte(strings.TrimSuffix(string(plain), "}") + `,"releaseNotes":[{"component":"x"}]}`)
	if _, err := Compute(Input{Pack: bad, Lines: lines("prometheus", "1.8", "1.9"), Now: baselineNow}); err == nil {
		t.Fatal("a refused section was counted")
	}
}
