// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package knowledgerelease

// Run with: go test -tags prufyx_synthetic_knowledge ./internal/maintainer/knowledgerelease/

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
)

func notesReleaseSection(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := relnotes.Marshal([]relnotes.Record{{
		Component: "pkg:github/aeraki-mesh/aeraki", Repository: "https://github.com/aeraki-mesh/aeraki", Derivation: relnotes.Derivation,
		ReadAt: "2026-10-01", ValidUntil: "2026-10-31",
		Releases: []relnotes.Release{{Version: "1.2.0", Tag: "v1.2.0", Commit: strings.Repeat("a", 40), Text: relnotes.TextNone}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Below the notes floor, or with the oldest client unknown, the signed package
// carries no release notes record and no floor, and the receipt counts what was
// left out. From the floor it ships them and the signed index names the floor.
// A record that ran out long ago never shortens the release.
func TestReleaseCountsReleaseNotesLeftOutBelowTheFloor(t *testing.T) {
	restore, err := cncfcheck.UseSyntheticRecords(nil, nil, cncfcheck.SyntheticRecords{ReleaseNotes: notesReleaseSection(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer restore()

	below := projectsFixture(t)
	below.OldestClient = "v0.1.0-beta.0"
	result, err := Run(below)
	if err != nil {
		t.Fatal(err)
	}
	if result.ReleaseNotesExcluded != 1 {
		t.Fatalf("the receipt counts %d records left out, want 1", result.ReleaseNotesExcluded)
	}
	if _, err := os.Stat(filepath.Join(below.OutputDir, "knowledge", "cncf", "projects", "aeraki-mesh.v1.json")); err == nil {
		t.Fatal("a target of notes alone is shipped below the floor")
	}
	if raw, err := json.Marshal(result); err != nil || !strings.Contains(string(raw), `"releaseNotesExcluded":1`) {
		t.Fatalf("receipt output %s: %v", raw, err)
	}
	if min, ok := cncfcheck.ExternalIndexMinClient(writtenIndex(t, below)); ok && min == cncfcheck.ReleaseNotesFloor {
		t.Fatalf("an index without the records names the floor %q", min)
	}
	unknown := projectsFixture(t)
	unknown.OldestClient = ""
	if result, err = Run(unknown); err != nil || result.ReleaseNotesExcluded != 1 {
		t.Fatalf("unknown oldest client: %+v %v", result, err)
	}

	at := projectsFixture(t)
	at.OldestClient = cncfcheck.ReleaseNotesFloor
	shipped, err := Run(at)
	if err != nil {
		t.Fatal(err)
	}
	if shipped.ReleaseNotesExcluded != 0 {
		t.Fatalf("%d left out at the floor", shipped.ReleaseNotesExcluded)
	}
	if min, ok := cncfcheck.ExternalIndexMinClient(writtenIndex(t, at)); !ok || min != cncfcheck.ReleaseNotesFloor {
		t.Fatalf("signed index names %q, want %s", min, cncfcheck.ReleaseNotesFloor)
	}
	if _, err := os.Stat(filepath.Join(at.OutputDir, "knowledge", "cncf", "projects", "aeraki-mesh.v1.json")); err != nil {
		t.Fatalf("the address-only target is not shipped from the floor: %v", err)
	}
	if shipped.Expires != result.Expires && shipped.Expires < result.Expires {
		t.Fatalf("a lapsed address record shortened the release: %s against %s", shipped.Expires, result.Expires)
	}
}

// One release below both floors: the community projects its oldest client does
// not know and the release notes records are both left out, and the receipt
// counts them apart. Neither count includes the other.
func TestReleaseCountsCommunityProjectsAndReleaseNotesApart(t *testing.T) {
	restore, err := cncfcheck.UseSyntheticRecords(nil, nil, cncfcheck.SyntheticRecords{ReleaseNotes: notesReleaseSection(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	o := projectsFixture(t)
	o.OldestClient = "v0.1.0-beta.1"
	result, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	var unknown []string
	for _, slug := range shippedCommunityProjects(t) {
		ships, err := cncfcheck.CommunityTargetShips(slug, o.OldestClient)
		if err != nil {
			t.Fatal(err)
		}
		if !ships {
			unknown = append(unknown, slug)
		}
	}
	if result.CommunityProjectsExcluded != len(unknown) || len(result.CommunityProjectsLeftOut) != len(unknown) {
		t.Fatalf("the receipt counts %d community projects and names %v, want %v", result.CommunityProjectsExcluded, result.CommunityProjectsLeftOut, unknown)
	}
	if result.ReleaseNotesExcluded != 1 {
		t.Fatalf("the receipt counts %d release notes records, want 1", result.ReleaseNotesExcluded)
	}
	raw, err := json.Marshal(result)
	if err != nil || !strings.Contains(string(raw), `"releaseNotesExcluded":1`) {
		t.Fatalf("receipt output %s: %v", raw, err)
	}
	if _, err := os.Stat(filepath.Join(o.OutputDir, "knowledge", "cncf", "projects", "aeraki-mesh.v1.json")); err == nil {
		t.Fatal("a target of notes alone is shipped below the floor")
	}
}
