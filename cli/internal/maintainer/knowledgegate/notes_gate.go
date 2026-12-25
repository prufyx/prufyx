// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"fmt"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
)

// A release notes record (relnotes) names, for a component, the upstream
// release pages by address. The gate admits a new or changed record only when
// git shows what the record states of git:
//
//   - every release's tag exists in the repository's tags and points at the
//     stated commit (the tag list the gate reads for every other record,
//     Source.Tags);
//   - the tag is a plain final-release tag the gate's own grammar reads
//     (v<version> or <version>) as exactly the stated version;
//   - no final release tag of the repository lies between the oldest and the
//     newest recorded release without being in the record, and no version is
//     tagged twice at two commits.
//
// The text of a release, its digest and the dates the record states are
// stated by the publisher and not derived: the gate cannot read them from git,
// and says so in the proof of every admitted record. The git comparison runs
// for every record, with or without an approval, and first: a record that git
// does not match, a source that cannot list the tags and a record the parser
// refuses are all refused, whatever approval is offered.
//
// What git cannot show is decided by a person. A new record, and every change
// of a record other than a renewal, needs an owner approval of subject
// releaseNotes for exactly the record (approveNotes, notes_approval.go): on
// top of the git check, never instead of it. A renewal (the base holds a
// record of the component, equal in every field but the read date and the end
// date, both moving forward) needs none. No statement, batch or bot key admits
// a record. The section changes no verdict.

// ProofGitTags names the admission of a release notes record: its tags and
// commits match git; text, digest and dates are stated and not derived.
const ProofGitTags = "git-tags"

// NotesProofText is what the summary prints for a record admitted with
// ProofGitTags: what was checked and what was not, and the record's digest as
// relnotes.RecordDigest computes it.
func NotesProofText(r *relnotes.Record) string {
	digest, err := relnotes.RecordDigest(*r)
	if err != nil {
		digest = "unreadable"
	}
	return fmt.Sprintf("tag and commit match git; text, digest and date are stated and not derived (record %s)", digest)
}

// proofText is what the summaries print for an admitted change: its proof, and
// for a release notes record what the proof covers and what it does not.
func (c *Change) proofText() string {
	if c.OK && c.Proof == ProofGitTags && c.Detail != "" {
		return c.Proof + ": " + c.Detail
	}
	if c.OK && c.Proof == ProofApproval && c.Section == sectionNotes && c.Detail != "" {
		return "owner approval and " + ProofGitTags + ": " + c.Detail
	}
	return c.Proof
}

// notesPre runs the checks of a release notes change that need no upstream.
func notesPre(c *Change, now time.Time) error {
	if c.rhead == nil || c.rhead.notes == nil {
		return fmt.Errorf("the change holds no release notes record")
	}
	if err := c.rhead.notes.Validate(); err != nil {
		return err
	}
	return notesFresh(*c.rhead.notes, now)
}

// notesFresh applies to the read date of a record the bound the gate applies to
// the derivation time of a mechanical change, at the gate's own clock: the day
// of the read is not after now plus the clock skew and not before now minus the
// derivation age. (The 30-day window from the read date to validUntil is the
// parser's, relnotes.Validate.)
func notesFresh(r relnotes.Record, now time.Time) error {
	read, err := time.Parse("2006-01-02", r.ReadAt)
	if err != nil {
		return fmt.Errorf("readAt %q is not a date", logSafe(r.ReadAt))
	}
	if read.After(now.Add(derivationClockSkew)) || read.Add(24*time.Hour).Before(now.Add(-MaxDerivationAge)) {
		return fmt.Errorf("readAt %s is outside the day range of the gate's clock %s", r.ReadAt, now.UTC().Format(time.RFC3339))
	}
	return nil
}

// rederiveNotes decides every release notes change against the repository's
// tags, listed once per repository. An upstream error is a refusal, never a
// pass.
func rederiveNotes(opts Options, changes []*Change) {
	if len(changes) == 0 {
		return
	}
	if opts.Source == nil {
		for _, c := range changes {
			c.fail("no upstream source is configured to list the tags")
		}
		return
	}
	cache := map[string][]extract.Tag{}
	failed := map[string]error{}
	for _, c := range changes {
		record := c.rhead.notes
		repo, err := extract.ParseRepo(strings.TrimPrefix(record.Repository, "https://"))
		if err != nil {
			c.fail(logSafe(err.Error()))
			continue
		}
		if err := failed[repo.Key]; err != nil {
			c.fail(err.Error())
			continue
		}
		tags, ok := cache[repo.Key]
		if !ok {
			if tags, err = opts.Source.Tags(repo); err != nil {
				err = fmt.Errorf("the tags of %s cannot be listed: %s", repo.Key, logSafe(err.Error()))
				failed[repo.Key] = err
				c.fail(err.Error())
				continue
			}
			cache[repo.Key] = tags
		}
		if err := notesMatchGit(*record, tags); err != nil {
			c.fail(err.Error())
			continue
		}
		c.OK, c.Proof, c.Detail = true, ProofGitTags, NotesProofText(record)
	}
}

// notesMatchGit checks a record against the repository's tags.
func notesMatchGit(record relnotes.Record, tags []extract.Tag) error {
	if len(record.Releases) == 0 {
		return fmt.Errorf("the record names no release")
	}
	byName := map[string]string{}
	for _, t := range tags {
		if prev, dup := byName[t.Name]; dup && prev != t.Commit {
			return fmt.Errorf("tag %s names two commits in the tag list", logSafe(t.Name))
		}
		byName[t.Name] = t.Commit
	}
	stated := map[string]bool{}
	for _, rel := range record.Releases {
		stated[rel.Version] = true
		if rel.Tag != rel.Version && rel.Tag != "v"+rel.Version {
			return fmt.Errorf("tag %s of release %s is not v%s or %s: the gate reads no other spelling", logSafe(rel.Tag), rel.Version, rel.Version, rel.Version)
		}
		commit, ok := byName[rel.Tag]
		if !ok {
			return fmt.Errorf("tag %s of release %s is not in the tags of %s", logSafe(rel.Tag), rel.Version, logSafe(record.Repository))
		}
		if !commitHexRE.MatchString(commit) {
			return fmt.Errorf("tag %s has no full commit", logSafe(rel.Tag))
		}
		if commit != rel.Commit {
			return fmt.Errorf("tag %s points at %s, the record states %s", logSafe(rel.Tag), commit, logSafe(rel.Commit))
		}
	}
	oldest, newest := record.Releases[0].Version, record.Releases[len(record.Releases)-1].Version
	var set crdversions.FinalSet
	for _, t := range tags {
		for _, prefix := range listedTagPrefixes {
			version, padded, ok := crdversions.ReadFinalTag(prefix, 9, t.Name)
			if !ok {
				continue
			}
			if !commitHexRE.MatchString(t.Commit) {
				return fmt.Errorf("tag %s has no full commit", logSafe(t.Name))
			}
			if err := set.Add(version, padded, t.Commit); err != nil {
				return fmt.Errorf("release %s: %v", version, err)
			}
			if relnotes.Compare(version, oldest) >= 0 && relnotes.Compare(version, newest) <= 0 && !stated[version] {
				return fmt.Errorf("the tags show release %s between the recorded %s and %s, which the record leaves out", version, oldest, newest)
			}
		}
	}
	if err := set.Err(); err != nil {
		return fmt.Errorf("the final release tags are ambiguous: %v", err)
	}
	return nil
}
