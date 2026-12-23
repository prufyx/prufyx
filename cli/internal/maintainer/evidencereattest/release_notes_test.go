// SPDX-License-Identifier: AGPL-3.0-only

package evidencereattest

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/relnotes"
)

// A renewal never changes the release notes section: it must be present in
// both packs or in neither, and byte-identical.
func TestCheckV10ReleaseNotesNeverChangeInARenewal(t *testing.T) {
	priorDoc, err := loadPack(standardRecordPack(t, baseNow))
	if err != nil {
		t.Fatal(err)
	}
	section := func(readAt, validUntil string) json.RawMessage {
		raw, err := relnotes.Marshal([]relnotes.Record{{
			Component: "pkg:github/example/widget", Repository: "https://github.com/example/widget", Derivation: relnotes.Derivation,
			ReadAt: readAt, ValidUntil: validUntil,
			Releases: []relnotes.Release{{Version: "1.2.0", Tag: "v1.2.0", Commit: strings.Repeat("a", 40), Text: relnotes.TextNone}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	with := priorDoc
	with.ReleaseNotes = section("2026-12-23", "2027-01-22")
	if err := checkV10(with, with); err != nil {
		t.Fatalf("an unchanged section: %v", err)
	}
	other := priorDoc
	other.ReleaseNotes = section("2026-12-22", "2027-01-21")
	for name, pair := range map[string][2]packDocument{
		"added":   {priorDoc, with},
		"removed": {with, priorDoc},
		"changed": {with, other},
	} {
		if err := checkV10(pair[0], pair[1]); err == nil || !strings.Contains(err.Error(), "V10:") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
