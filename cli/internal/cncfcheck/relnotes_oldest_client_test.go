// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"testing"
)

// A package for the oldest supported client v0.1.0-beta.3, built from a pack
// that holds release notes records, is the package of the pack without them:
// the same index bytes, the same target bytes, no releaseNotes member, no
// notes-only mark and not the pack schema level of the section. A client that
// predates the section therefore meets neither the section nor its level.
func TestPackageForTheOldestClientWithNotesRecordsHoldsNoSectionAndNoLevel(t *testing.T) {
	withNotes := recordsPack(t, recordSections{ReleaseNotes: aerakiNotes(t)})
	without := recordsPack(t, recordSections{})
	for _, pin := range []string{"v0.1.0-beta.3", "v0.1.0-beta.2", ""} {
		gotIndex, got, _, err := BuildExternalTargetsFromPackPinned(withNotes, "5", pin)
		if err != nil {
			t.Fatalf("pin %q: %v", pin, err)
		}
		wantIndex, want, _, err := BuildExternalTargetsFromPackPinned(without, "5", pin)
		if err != nil {
			t.Fatalf("pin %q: %v", pin, err)
		}
		if !bytes.Equal(gotIndex.Bytes, wantIndex.Bytes) {
			t.Fatalf("pin %q: the index differs from the index of the pack without the section", pin)
		}
		if len(got) != len(want) {
			t.Fatalf("pin %q: %d targets, %d without the section", pin, len(got), len(want))
		}
		all := [][]byte{gotIndex.Bytes}
		for i := range got {
			if got[i].Path != want[i].Path || !bytes.Equal(got[i].Bytes, want[i].Bytes) {
				t.Fatalf("pin %q: %s differs from the package without the section", pin, got[i].Path)
			}
			all = append(all, got[i].Bytes)
		}
		for _, raw := range all {
			for _, trace := range []string{"releaseNotes", "notesOnly", packSchemaReleaseNotes} {
				if bytes.Contains(raw, []byte(trace)) {
					t.Fatalf("pin %q: a trace of the section stays in the package: %s", pin, trace)
				}
			}
		}
	}
}
