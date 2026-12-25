// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
)

// ReleaseNotesFloor is the first release a published package may carry the
// releaseNotes section to. A released client refuses a pack member it does not
// know, so a package that carries the section names this version as its
// minClientVersion, and an older client reports it as too new (exit 15) before
// it reads any project target. It is a build-time constant: raising it is a
// code change, and it must be above every release tag that predates the
// section and above the oldest supported client. A test pins these rules
// against the release tags: v0.1.0-beta.4 does not hold the section. If this
// code is not part of v0.1.0-beta.5, this constant (and the value its test
// pins) must become the next release before the first package that carries the
// section is signed.
const ReleaseNotesFloor = "v0.1.0-beta.5"

// ErrNotesFloorInvalid is joined with ErrIntegrity when the release notes
// floor, or the oldest supported client version it is compared with, is not a
// version.
var ErrNotesFloorInvalid = errors.New("the release notes client floor or the oldest supported client is not a version")

// ReleaseNotesShip reports whether a package built for clients no older than
// oldestClient may carry the section: only when oldestClient is a version at or
// above the floor. An empty version never ships it; the error is set only for
// a non-empty value that is not a version.
func ReleaseNotesShip(oldestClient string) (bool, error) {
	return releaseNotesShip(oldestClient, ReleaseNotesFloor)
}

func releaseNotesShip(oldestClient, floor string) (bool, error) {
	if !buildidentity.ValidVersion(floor) {
		return false, errors.Join(ErrIntegrity, ErrNotesFloorInvalid)
	}
	if oldestClient == "" {
		return false, nil
	}
	if !buildidentity.ValidVersion(oldestClient) {
		return false, errors.Join(ErrIntegrity, ErrNotesFloorInvalid)
	}
	return buildidentity.AtLeast(oldestClient, floor), nil
}

// ExcludeReleaseNotes is the one function that decides whether a published
// package carries the releaseNotes section. section is the exact bytes of a
// pack's section (nil or empty when it has none). While the oldest supported
// client is below the floor, or not known (empty), the whole section is left
// out and its records are counted; otherwise it is returned unchanged. The
// result is nil, never an empty array, when nothing is left. It runs before
// anything is signed.
func ExcludeReleaseNotes(section json.RawMessage, oldestClient string) (kept json.RawMessage, excluded int, err error) {
	return excludeReleaseNotes(section, oldestClient, ReleaseNotesFloor)
}

func excludeReleaseNotes(section json.RawMessage, oldestClient, floor string) (json.RawMessage, int, error) {
	ships, err := releaseNotesShip(oldestClient, floor)
	if err != nil {
		return nil, 0, err
	}
	if len(section) == 0 {
		return nil, 0, nil
	}
	if ships {
		return section, 0, nil
	}
	records, err := relnotes.Parse(section)
	if err != nil {
		return nil, 0, ErrIntegrity
	}
	return nil, len(records), nil
}

// dropReleaseNotes applies the notes floor to the records of a build. While
// the oldest supported client is below the floor, every notes record leaves the
// per-project sections, and a project that then holds nothing leaves the build.
// It runs after the community rule, so the records of a community project that
// rule left out are not seen here: that project is left out once and counted
// once, as a community project. It returns the number of records left out.
func dropReleaseNotes(base *bundle, byProject map[string][]Entry, records map[string]recordSections, oldestClient, floor string) (int, error) {
	ships, err := releaseNotesShip(oldestClient, floor)
	if err != nil {
		return 0, err
	}
	if ships {
		return 0, nil
	}
	base.pack.ReleaseNotes = nil
	left := 0
	for project, sections := range records {
		if len(sections.ReleaseNotes) == 0 {
			continue
		}
		parsed, err := relnotes.Parse(sections.ReleaseNotes)
		if err != nil {
			return 0, ErrIntegrity
		}
		left += len(parsed)
		sections.ReleaseNotes = nil
		if !sections.empty() {
			records[project] = sections
			continue
		}
		delete(records, project)
		if len(byProject[project]) == 0 {
			delete(byProject, project)
		}
	}
	return left, nil
}

// withoutReleaseNotes is the pack with its releaseNotes section removed and its
// schema level recomputed. A single-target export names no client and no floor,
// so it never carries the section.
func withoutReleaseNotes(pack rulePack) (rulePack, error) {
	if len(pack.ReleaseNotes) == 0 {
		return pack, nil
	}
	pack.ReleaseNotes = nil
	schema, err := requiredPackSchema(pack)
	if err != nil {
		return rulePack{}, ErrIntegrity
	}
	pack.Schema = schema
	return pack, nil
}

// SectionCarriesReleaseNotes reports whether a releaseNotes section holds
// anything. A section that is present counts as carrying records whatever it
// holds, so a caller that refuses on true refuses on doubt.
func SectionCarriesReleaseNotes(section json.RawMessage) bool { return len(section) > 0 }

// CheckReleaseNotesShipping is the publish check for a built package: index is
// the exact index target and targets the exact project targets. A package that
// carries release notes records is refused unless its index names a
// minClientVersion that is a version at or above the floor, and unless the
// oldest supported client is itself at or above the floor (the exclusion makes
// the second case unreachable, so reaching it is a defect). A package without
// records is not constrained. Any target that cannot be read refuses.
func CheckReleaseNotesShipping(index []byte, targets [][]byte, oldestClient string) error {
	carries, err := checkReleaseNotesFloor(index, targets)
	if err != nil || !carries {
		return err
	}
	ships, err := ReleaseNotesShip(oldestClient)
	if err != nil || !ships {
		return fmt.Errorf("the package carries release notes records while the oldest supported client is below %s", ReleaseNotesFloor)
	}
	return nil
}

// CheckReleaseNotesFloor is the part of the shipping check that needs no
// knowledge of the oldest supported client. Every admission of a target set
// runs it, so a set read from a directory is held to the same floor as a built
// release.
func CheckReleaseNotesFloor(index []byte, targets [][]byte) error {
	_, err := checkReleaseNotesFloor(index, targets)
	return err
}

func checkReleaseNotesFloor(index []byte, targets [][]byte) (bool, error) {
	carries := false
	for _, raw := range targets {
		var envelope struct {
			Pack struct {
				ReleaseNotes json.RawMessage `json:"releaseNotes"`
			} `json:"pack"`
		}
		if json.Unmarshal(raw, &envelope) != nil {
			return false, fmt.Errorf("a project target cannot be read")
		}
		if SectionCarriesReleaseNotes(envelope.Pack.ReleaseNotes) {
			carries = true
		}
	}
	if !carries {
		return false, nil
	}
	min, ok := ExternalIndexMinClient(index)
	if !ok || !buildidentity.ValidVersion(min) || !buildidentity.AtLeast(min, ReleaseNotesFloor) {
		return true, fmt.Errorf("the package carries release notes records but its minClientVersion is absent or below %s", ReleaseNotesFloor)
	}
	return true, nil
}
