// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
)

// admitReleaseNotes locates the pack's release notes section by its exact
// member name, requires the decoded field to hold exactly those bytes, parses
// it strictly and requires every record's component to be the subject
// component of a catalog project. A component that has any other record in the
// same pack (a change-list row or other line attestation, a served-API list, a
// path policy) has no release notes record: the address stands only where
// nothing else is known, so a project never carries both. Any problem rejects
// the whole pack. A pack without the section admits an empty index.
//
// The records are statements about where upstream wrote something. They take
// no part in any rule, claim or verdict, and they carry no evidence block, so
// they take no part in any end date of the rules and records the freshness
// gate reads (see earliestExternalExpiry and EmbeddedEvidenceAge).
func admitReleaseNotes(packRaw []byte, field json.RawMessage, projects []projectIdentity, others recordSections) (relnotes.Index, error) {
	section, present, err := lineattest.PackMemberSection(packRaw, relnotes.PackMember)
	if err != nil || present != (len(field) > 0) || !bytes.Equal(section, field) {
		return relnotes.Index{}, ErrIntegrity
	}
	if !present {
		return relnotes.NewIndex(nil), nil
	}
	records, err := relnotes.Parse(section)
	if err != nil {
		return relnotes.Index{}, ErrIntegrity
	}
	subjects := subjectComponents(projects)
	taken := map[string]bool{}
	for _, other := range []json.RawMessage{others.LineAttestations, others.PathPolicies, others.ServedAPIs} {
		if len(other) == 0 {
			continue
		}
		components, err := sectionComponents(other)
		if err != nil {
			return relnotes.Index{}, ErrIntegrity
		}
		for _, component := range components {
			taken[component] = true
		}
	}
	for _, record := range records {
		if !subjects[record.Component] || taken[record.Component] || inAFamily(record.Component) {
			return relnotes.Index{}, ErrIntegrity
		}
	}
	return relnotes.NewIndex(records), nil
}

// inAFamily reports whether a change-list family admits the component (it has a
// changelog row): its answers come from that family, and an address list never
// stands beside them, whether or not a record exists yet. The components that
// have records of definitions are the ones the pack's own records name.
func inAFamily(component string) bool {
	for _, id := range []string{lineattest.FamilyChangelogListedEntries, lineattest.FamilyChangelogAttestedEntries} {
		if family, ok := lineattest.LookupFamily(id); ok && family.Admits(component) {
			return true
		}
	}
	return false
}

// notesOnlyEnd is the end date of a target that holds release notes records and
// no rule and no other record: the latest end of the day of the earliest
// validUntil among them. The records never lower the end date of a target
// that holds evidence.
func notesOnlyEnd(section json.RawMessage) (time.Time, error) {
	records, err := relnotes.Parse(section)
	if err != nil {
		return time.Time{}, ErrIntegrity
	}
	var earliest time.Time
	for _, record := range records {
		end, ok := record.End()
		if !ok {
			return time.Time{}, ErrIntegrity
		}
		if earliest.IsZero() || end.Before(earliest) {
			earliest = end
		}
	}
	return earliest, nil
}

// ReleaseNotesFor is the release notes address record of the component in this
// snapshot; ok is false when it has none.
func (k *ScanKnowledge) ReleaseNotesFor(component string) (relnotes.Record, bool) {
	b, ok := k.bundleForComponent(component)
	if !ok {
		return relnotes.Record{}, false
	}
	return b.relNotes.For(component)
}
