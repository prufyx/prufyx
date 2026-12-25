// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencereattest"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
)

// These tests run the whole gate (Verify), not the helpers: git decides every
// release notes record first. A new or changed one also needs an owner
// approval of subject releaseNotes (notes_approval_test.go); a statement or a
// batch never admits one, an approval never admits one git refuses, and a
// record in the same change as other records neither helps them nor is helped
// by them.

const notesVerifyComponent = "pkg:github/aeraki-mesh/aeraki"

func notesVerifyRecord() relnotes.Record {
	r := relnotes.Record{Component: notesVerifyComponent, Repository: "https://github.com/aeraki-mesh/aeraki", Derivation: relnotes.Derivation, ReadAt: "2026-10-03", ValidUntil: "2026-11-02"}
	for i, v := range []string{"1.2.0", "1.3.0"} {
		r.Releases = append(r.Releases, relnotes.Release{Version: v, Tag: "v" + v, Commit: notesSha(byte('a' + i)), Text: relnotes.TextNone})
	}
	return r
}

// withNotes puts the section into the head pack and moves its schema level.
func withNotes(t *testing.T, head Tree, rec relnotes.Record) {
	t.Helper()
	section, err := relnotes.Marshal([]relnotes.Record{rec})
	if err != nil {
		t.Fatal(err)
	}
	editPack(t, head, cncfRulesPath, func(p *packDoc) {
		p.fields[relnotes.PackMember] = json.RawMessage(section)
		p.fields["schema"] = json.RawMessage(`"prufyx.io/cncf-source-rule-pack/v1alpha16"`)
	})
}

func notesChangeOf(t *testing.T, r *Report) *Change {
	t.Helper()
	for _, c := range r.Changes {
		if c.Section == sectionNotes {
			return c
		}
	}
	t.Fatalf("no release notes change among %d changes", len(r.Changes))
	return nil
}

func gitTags(commitOfSecond string) *servedFake {
	tags := notesTags("1.2.0", "1.3.0")
	if commitOfSecond != "" {
		tags[1].Commit = commitOfSecond
	}
	return &servedFake{tags: tags}
}

func TestGateReleaseNotesGitDecidesFirst(t *testing.T) {
	t.Parallel()
	id := NotesRecordID(notesVerifyComponent)
	run := func(t *testing.T, head, base Tree, src Source) *Report {
		return runGate(t, Options{Base: base, Head: head, Source: src, Author: DefaultBotLogin})
	}

	t.Run("git matches: the tags alone no longer admit a new record", func(t *testing.T) {
		base, head := trees(t)
		withNotes(t, head, notesVerifyRecord())
		c := notesChangeOf(t, run(t, head, base, gitTags("")))
		if c.OK || c.Proof != "" || c.RuleID != id || !strings.Contains(c.Detail, "owner approval") {
			t.Fatalf("change %+v", c)
		}
	})

	t.Run("git matches: admitted with the owner approval", func(t *testing.T) {
		g := newNotesGate(t, nil, notesVerifyRecord())
		g.approve(t, notesVerifyRecord(), nil, nil)
		c := notesChangeOf(t, g.run(t, gitTags("")))
		if !c.OK || c.Proof != ProofApproval || c.RuleID != id {
			t.Fatalf("change %+v", c)
		}
	})

	t.Run("git does not match: refused", func(t *testing.T) {
		base, head := trees(t)
		withNotes(t, head, notesVerifyRecord())
		c := notesChangeOf(t, run(t, head, base, gitTags(notesSha('f'))))
		if c.OK || c.Proof != "" {
			t.Fatalf("a record git does not match was admitted: %+v", c)
		}
	})

	t.Run("git does not match: an owner approval for it admits nothing", func(t *testing.T) {
		key := newApprovalKey(t)
		base, head := trees(t)
		withNotes(t, head, notesVerifyRecord())
		key.pinBoth(t, base, head, "airstand")
		named := func(ruleID, subject, scope string) ApprovalRecord {
			return ApprovalRecord{
				BaseDigest: ApprovalBaseAbsent, CandidateDigest: recordDigest(t, head, id), CandidateID: "cand-1",
				DecidedAt: gateNow.Add(-time.Hour).Format(time.RFC3339), Decision: "approve", Identity: "airstand", Pack: "cncf", RuleID: ruleID,
				Subject: subject, Scope: scope,
			}
		}
		// An approval that names the record's own id cannot be written: the
		// format refuses it before any signature.
		for _, subject := range []string{ApprovalSubjectPathPolicy, ApprovalSubjectLineAttestation, ""} {
			if _, err := SignedApprovalBytes(named(id, subject, "")); err == nil {
				t.Fatalf("subject %q: an approval naming %s has a valid form", subject, id)
			}
		}
		// A forged file at the record's own approval path, signed by the
		// pinned key over the exact id with the validation bypassed, admits
		// nothing either.
		forge := func(r ApprovalRecord) []byte {
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			out, err := json.MarshalIndent(ApprovalEnvelope{Schema: ApprovalSchema, Record: r, KeyID: ApprovalKeyID(key.public), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key.private, append([]byte(ApprovalDomain), raw...)))}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			return append(out, '\n')
		}
		for _, r := range []ApprovalRecord{
			named(id, "", ""),
			named(id, ApprovalSubjectPathPolicy, notesVerifyComponent),
			named(id, ApprovalSubjectLineAttestation, notesVerifyComponent),
			named("release-notes-aeraki", ApprovalSubjectPathPolicy, notesVerifyComponent),
		} {
			writeFile(t, approvalPath(head, id), forge(r))
			c := notesChangeOf(t, run(t, head, base, gitTags(notesSha('f'))))
			if c.OK || c.Proof == ProofApproval {
				t.Fatalf("%+v: an approval admitted a record git does not match: %+v", r, c)
			}
		}
	})

	t.Run("git does not match: a batch aimed at it admits nothing", func(t *testing.T) {
		f := newBatchFixture(t, 1)
		withNotes(t, f.head, notesVerifyRecord())
		rec := f.record(t)
		entry := rec.Entries[0]
		entry.ID, entry.CandidateDigest = id, recordDigest(t, f.head, id)
		rec.Entries = append(rec.Entries, entry)
		sortEntries(rec.Entries)
		f.reseal(t, &rec)
		f.signAndWrite(t, rec)
		r := run(t, f.head, f.base, gitTags(notesSha('f')))
		if c := notesChangeOf(t, r); c.OK || c.Proof == ProofBatchApproval {
			t.Fatalf("a batch admitted a record git does not match: %+v", c)
		}
		// The same batch beside matching tags changes nothing: the record
		// still needs its own owner approval.
		if c := notesChangeOf(t, run(t, f.head, f.base, gitTags(""))); c.OK || c.Proof == ProofBatchApproval {
			t.Fatalf("matching tags beside a batch: %+v", c)
		}
	})

	t.Run("git does not match: a source that cannot list the tags admits nothing", func(t *testing.T) {
		base, head := trees(t)
		withNotes(t, head, notesVerifyRecord())
		for name, src := range map[string]Source{"no source": nil, "tags cannot be listed": &servedFake{tagsErr: extract.ErrNotFound}} {
			if c := notesChangeOf(t, run(t, head, base, src)); c.OK {
				t.Fatalf("%s: admitted %+v", name, c)
			}
		}
	})

	t.Run("beside a path policy: neither helps the other", func(t *testing.T) {
		key := newApprovalKey(t)
		policy := reviewedPolicyID
		setup := func(t *testing.T) (Tree, Tree) {
			base, head := policyTrees(t, "", "sequential_minor")
			withNotes(t, head, notesVerifyRecord())
			key.pinBoth(t, base, head, "airstand")
			return base, head
		}
		change := func(r *Report, section string) *Change {
			for _, c := range r.Changes {
				if c.Section == section {
					return c
				}
			}
			t.Fatalf("no %s change", section)
			return nil
		}
		// The policy has its owner approval; the notes do not match git. The
		// policy is admitted, the notes are not.
		base, head := setup(t)
		writeFile(t, approvalPath(head, policy), key.sign(t, policyApproval(policy, recordComponent, ApprovalBaseAbsent, recordDigest(t, head, policy))))
		r := run(t, head, base, gitTags(notesSha('f')))
		if p := change(r, "pathPolicies"); !p.OK || p.Proof != ProofApproval {
			t.Fatalf("the approved policy was held back by the notes: %+v", p)
		}
		if n := change(r, sectionNotes); n.OK {
			t.Fatalf("the approved policy admitted the notes: %+v", n)
		}
		// The notes match git and have their own approval; the policy has
		// none. The notes are admitted, the policy is not.
		base, head = setup(t)
		nid, err := NotesApprovalID(notesVerifyComponent)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, approvalPath(head, nid), notesApprovalFile(t, key, notesVerifyRecord(), nil, nil))
		r = run(t, head, base, gitTags(""))
		if n := change(r, sectionNotes); !n.OK || n.Proof != ProofApproval {
			t.Fatalf("the notes were held back by the policy: %+v", n)
		}
		if p := change(r, "pathPolicies"); p.OK {
			t.Fatalf("the matching notes admitted the policy: %+v", p)
		}
	})
}

// A verified automated statement that names a notes record as renewed does
// not admit it: the record's basis is stated, and admitRecord refuses that
// before it reads the statement. The same input with a reviewed record gets
// past that check, so the statement itself is good.
func TestAdmitRecordGivesAStatedNotesRecordNoHelpFromAStatement(t *testing.T) {
	t.Parallel()
	f := newRecordFixture(t, false)
	o := f.opts()
	o.Now = f.now
	cls, err := Classify(o.Layout, f.base, f.head)
	if err != nil {
		t.Fatal(err)
	}
	var att *Change
	for _, c := range cls.Changes {
		if c.RuleID == reviewedAttestationID {
			att = c
		}
	}
	if att == nil || !att.renewal {
		t.Fatalf("attestation change %+v", att)
	}
	stmt := statementResult{OK: true, Role: evidencereattest.RoleAutomation, Stem: "0001", Renewed: map[string]bool{reviewedAttestationID: true}, Statement: f.stmt}
	noKeys := func() (*ApprovalKeys, error) { return nil, os.ErrNotExist }
	noCheck := func(string, *record, bool) error { return nil }
	run := func(edit func(c *Change)) *Change {
		c := *att
		edit(&c)
		c.OK, c.Proof, c.Detail = false, "", ""
		admitRecord(&c, stmt, noKeys, noCheck, &baseApprovals{opts: o}, nil, o)
		return &c
	}
	// The comparison: the statement is good for a reviewed record.
	if c := run(func(c *Change) {}); !c.OK || c.Proof != ProofReattestation {
		t.Fatalf("the statement is not good for a reviewed record: %+v", c)
	}
	// A notes change with a stated record and the same statement.
	c := run(func(c *Change) {
		c.Section = sectionNotes
		h := *c.rhead
		h.Basis = "stated"
		c.rhead = &h
		c.renewal = true
	})
	if c.OK || c.Proof != "" || !strings.Contains(c.Detail, "not admitted here") {
		t.Fatalf("a statement admitted or helped a stated notes record: %+v", c)
	}
}
