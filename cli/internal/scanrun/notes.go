// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"time"

	"github.com/prufyx/prufyx/cli/internal/relnotes"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// notesSource is knowledge that can name a project's release notes record.
// It is optional: knowledge that cannot is read as holding none.
type notesSource interface {
	ReleaseNotesFor(component string) (relnotes.Record, bool)
}

// releaseNotesSection builds the release notes section of one project the scan
// does not evaluate: the recorded releases after the start and up to the end of
// the step, each with its address, commit and the date it was read. It
// evaluates nothing and sets no verdict. ok is false when the knowledge holds
// no record for the component, or the step is not from one final x.y.z up to
// another: nothing is then named.
func releaseNotesSection(knowledge Knowledge, now time.Time, slug, component, from, to string) (scanreport.ReleaseNotes, bool) {
	source, ok := knowledge.(notesSource)
	if !ok || component == "" {
		return scanreport.ReleaseNotes{}, false
	}
	record, ok := source.ReleaseNotesFor(component)
	if !ok {
		return scanreport.ReleaseNotes{}, false
	}
	step, ok := record.Step(from, to)
	if !ok {
		return scanreport.ReleaseNotes{}, false
	}
	section := scanreport.ReleaseNotes{
		Component: slug, From: from, To: to, Repository: record.Repository,
		ReadAt: record.ReadAt, ValidUntil: record.ValidUntil,
		NotReadAgain: !record.Current(now), Releases: []scanreport.NotesRelease{},
	}
	for _, release := range step.Inside {
		section.Releases = append(section.Releases, scanreport.NotesRelease{
			Version: release.Version, Address: record.Address(release), Commit: release.Commit,
			ReadAt: record.ReadAt, Text: release.Text,
		})
	}
	if step.BeforeOldest {
		section.BeforeOldest = record.Releases[0].Version
	}
	if step.AfterNewest {
		section.AfterNewest = record.Releases[len(record.Releases)-1].Version
	}
	return section, true
}
