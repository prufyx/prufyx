// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package cncfcheck

// Run with: go test -tags prufyx_synthetic_knowledge ./internal/cncfcheck/

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
	"github.com/prufyx/prufyx/cli/internal/communityidentity"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// What a package for the oldest supported client holds of the community
// identity list, with a NON-empty list (the shipped one is empty, so the list
// is injected for the test). A listed project reaches a package only as a
// community project: a target under the community path with the community mark
// in the index, which a client at CommunityTargetFloor accepts by the shape of
// its path and never reads. Below that floor the target is left out whole, and
// the release notes of the project follow the notes floor, not the list.

const (
	listedOwner     = "acme-labs"
	listedName      = "widget"
	listedComponent = "pkg:github/acme-labs/widget"
)

func listedVersionCommit(version string) string {
	sum := strings.Repeat("0", 40) + strings.NewReplacer(".", "").Replace(version)
	return sum[len(sum)-40:]
}

func listedChangeRecord(line string, from, to []string) lineattest.LineAttestation {
	release := func(versions []string) []lineattest.Release {
		var out []lineattest.Release
		for _, v := range versions {
			out = append(out, lineattest.Release{Version: v, Commit: listedVersionCommit(v)})
		}
		return out
	}
	a := lineattest.LineAttestation{
		Component: listedComponent, Line: line, FactFamily: lineattest.FamilyChangelogListedEntries, Completeness: lineattest.Completeness, RuleIDs: []string{},
		Releases: &lineattest.Releases{From: release(from), To: release(to)},
		Evidence: lineattest.Evidence{
			Basis: constraintengine.BasisMechanical, ReviewedAt: "2026-12-01T00:00:00Z", ValidUntil: "2027-03-01T00:00:00Z", DerivedAt: "2026-12-01T00:00:00Z",
			Extractor: &constraintengine.Extractor{ID: "changelog.listed.widget", Version: "1.0.0", CodeDigest: "sha256:" + strings.Repeat("c", 64)},
		},
	}
	for i, v := range to {
		a.Evidence.Sources = append(a.Evidence.Sources, constraintengine.SourceEvidence{
			ID: "changelog-" + v, URL: "https://github.com/acme-labs/widget/blob/" + listedVersionCommit(v) + "/CHANGELOG/CHANGELOG-" + line + ".md",
			Revision: listedVersionCommit(v), ContentDigest: "sha256:" + strings.Repeat("0", 63) + string(rune('1'+i)), StartLine: 10 + i, EndLine: 20 + i,
		})
	}
	return a
}

func listedRecords(t *testing.T, attestation, notes bool) SyntheticRecords {
	t.Helper()
	var records SyntheticRecords
	if attestation {
		raw, err := json.Marshal([]lineattest.LineAttestation{listedChangeRecord("3.6", []string{"3.5.0", "3.5.1"}, []string{"3.6.0", "3.6.1"})})
		if err != nil {
			t.Fatal(err)
		}
		records.LineAttestations = raw
	}
	if notes {
		records.ReleaseNotes = notesSection(t, notesRecord(listedComponent, "2026-12-23", "2027-01-22", "3.5.0", "3.6.0", "3.6.1"))
	}
	return records
}

func useListedProject(t *testing.T, records SyntheticRecords) string {
	t.Helper()
	row := mustIdentityRow(t, listedOwner, listedName)
	list, err := communityidentity.NewList([]communityidentity.Identity{row})
	if err != nil {
		t.Fatal(err)
	}
	restore, err := UseSyntheticIdentities(list, records)
	if err != nil {
		t.Fatalf("the knowledge with the listed project is refused: %v", err)
	}
	t.Cleanup(restore)
	return row.Slug
}

// syntheticBaseline is the package for the client pin from the synthetic
// knowledge with the empty list and no record: the control every case below is
// compared with, built from the same pack the cases use, so that only the list
// and its records differ.
func syntheticBaseline(t *testing.T, pin string) (ExternalTarget, []ExternalTarget) {
	t.Helper()
	empty, err := communityidentity.NewList(nil)
	if err != nil {
		t.Fatal(err)
	}
	restore, err := UseSyntheticIdentities(empty, SyntheticRecords{})
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	index, targets, _, err := BuildEmbeddedExternalTargetsForClient("5", nil, pin)
	if err != nil {
		t.Fatalf("baseline %s: %v", pin, err)
	}
	return index, targets
}

func targetsByPath(targets []ExternalTarget) map[string][]byte {
	out := map[string][]byte{}
	for _, target := range targets {
		out[target.Path] = target.Bytes
	}
	return out
}

func TestPackageForTheOldestClientWithAListedProject(t *testing.T) {
	// The package of the shipped, empty list, for each client.
	type built struct {
		index   ExternalTarget
		targets []ExternalTarget
	}
	baseline := map[string]built{}
	for _, pin := range []string{"v0.1.0-beta.2", "v0.1.0-beta.3"} {
		index, targets := syntheticBaseline(t, pin)
		baseline[pin] = built{index, targets}
	}
	slug := useListedProject(t, listedRecords(t, true, false))

	t.Run("beta.3 reads the target by its path shape only", func(t *testing.T) {
		pin := "v0.1.0-beta.3"
		index, targets, _, err := BuildEmbeddedExternalTargetsForClient("5", nil, pin)
		if err != nil {
			t.Fatal(err)
		}
		want := targetsByPath(baseline[pin].targets)
		listedPath := ProjectTargetPath(slug)
		if !strings.HasPrefix(listedPath, ExternalCommunityTargetPrefix) {
			t.Fatalf("the listed project is not under the community path: %s", listedPath)
		}
		carried := false
		for _, target := range targets {
			if target.Path == listedPath {
				carried = true
				if bytes.Contains(target.Bytes, []byte(`"releaseNotes"`)) || bytes.Contains(target.Bytes, []byte(packSchemaReleaseNotes)) {
					t.Fatal("the listed target carries the release notes section or its level")
				}
				continue
			}
			if !bytes.Equal(target.Bytes, want[target.Path]) {
				t.Fatalf("%s changed with the list", target.Path)
			}
			delete(want, target.Path)
		}
		if !carried {
			t.Fatal("the control does not carry the listed project: the test proves nothing")
		}
		delete(want, listedPath)
		if len(want) != 0 {
			t.Fatalf("targets of the package without the list are missing: %d", len(want))
		}
		// Only the community mark in the index, never the notes mark or the level.
		var doc struct {
			MinClientVersion string `json:"minClientVersion"`
			Projects         []struct {
				Project   string `json:"project"`
				Catalog   string `json:"catalog"`
				NotesOnly bool   `json:"notesOnly"`
			} `json:"projects"`
		}
		if err := json.Unmarshal(index.Bytes, &doc); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, entry := range doc.Projects {
			if entry.NotesOnly {
				t.Fatalf("the notes-only mark reaches a package for beta.3: %s", entry.Project)
			}
			if entry.Project == slug {
				found = true
				if entry.Catalog != CatalogCommunity {
					t.Fatalf("the listed project is marked %q", entry.Catalog)
				}
			}
		}
		if !found {
			t.Fatal("the index does not list the listed project")
		}
		if doc.MinClientVersion != "" && !buildidentity.AtLeast(pin, doc.MinClientVersion) {
			t.Fatalf("the package names %s, above the oldest supported client %s", doc.MinClientVersion, pin)
		}
		for _, trace := range []string{"releaseNotes", "notesOnly", packSchemaReleaseNotes} {
			if bytes.Contains(index.Bytes, []byte(trace)) {
				t.Fatalf("the index names %s", trace)
			}
		}
	})

	t.Run("a client that does not know the project gets none of it", func(t *testing.T) {
		pin := "v0.1.0-beta.2"
		index, targets, excluded, err := BuildEmbeddedExternalTargetsForClient("5", nil, pin)
		if err != nil {
			t.Fatal(err)
		}
		if len(excluded.CommunityProjects) != 1 || excluded.CommunityProjects[0] != slug {
			t.Fatalf("left out %v, want [%s]", excluded.CommunityProjects, slug)
		}
		want := targetsByPath(baseline[pin].targets)
		if len(targets) != len(want) {
			t.Fatalf("%d targets, %d without the list", len(targets), len(want))
		}
		for _, target := range targets {
			if !bytes.Equal(target.Bytes, want[target.Path]) {
				t.Fatalf("%s differs from the package without the list", target.Path)
			}
		}
		if bytes.Contains(index.Bytes, []byte(slug)) {
			t.Fatal("the index names the listed project")
		}
	})

	// A package for no named client leaves the listed change-list family out
	// first (ExcludeListedAttestations), so the listed project holds nothing
	// and nothing of it ships: the package is the one without the list. It
	// never refuses and never carries the project.
	t.Run("no named client leaves the project out", func(t *testing.T) {
		wantIndex, want := syntheticBaseline(t, "")
		index, targets, _, err := BuildEmbeddedExternalTargetsForClient("5", nil, "")
		if err != nil && !errors.Is(err, ErrCommunityClientUnknown) {
			t.Fatal(err)
		}
		if err != nil {
			return // refused: also nothing ships
		}
		if !bytes.Equal(index.Bytes, wantIndex.Bytes) || len(targets) != len(want) {
			t.Fatal("a package for no named client carries something of the listed project")
		}
		for i := range targets {
			if targets[i].Path != want[i].Path || !bytes.Equal(targets[i].Bytes, want[i].Bytes) {
				t.Fatalf("%s differs from the package without the list", targets[i].Path)
			}
		}
	})
}

// A listed project that holds release notes records and nothing else adds
// nothing to a package for beta.3: no target, no index entry, the same bytes.
func TestListedProjectWithOnlyNotesAddsNothingForTheOldestClient(t *testing.T) {
	pin := "v0.1.0-beta.3"
	wantIndex, want := syntheticBaseline(t, pin)
	useListedProject(t, listedRecords(t, false, true))
	index, targets, _, err := BuildEmbeddedExternalTargetsForClient("5", nil, pin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(index.Bytes, wantIndex.Bytes) || len(targets) != len(want) {
		t.Fatal("a notes-only listed project changed the package for beta.3")
	}
	for i := range targets {
		if targets[i].Path != want[i].Path || !bytes.Equal(targets[i].Bytes, want[i].Bytes) {
			t.Fatalf("%s changed", targets[i].Path)
		}
	}
}
