// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An owner-reviewed line attestation leaves the pack only with an owner
// approval of exactly that removal.

const attestationRemovalRefusal = "an owner-reviewed line attestation is removed only with an owner approval of this removal"

func removalApproval(id, line, base string) ApprovalRecord {
	return recordApproval(id, line, base, CandidateDigest(nil))
}

// Removing an attestation in one change and adding one in a later change
// would otherwise let an approval-bot key replace what the owner wrote: the
// second change is a new record, which a bot key may approve.
func TestReviewedAttestationCannotBeReplacedInTwoChanges(t *testing.T) {
	t.Parallel()
	const line = "1.25"
	id := attestationID(line)
	change := func(t *testing.T, baseLines, headLines []string, rec func(l *botLab) ApprovalRecord) *Report {
		t.Helper()
		b, head := attestedTrees(t, baseLines, headLines, nil)
		l := newBotLab(t)
		l.base, l.head = b, head
		l.pin()
		if rec != nil {
			r := rec(l)
			r.Identity, r.CandidateID = botA, "pr-42-"+testParentSHA
			l.both(head, l.bot, r)
		}
		opts := Options{Base: b, Head: head, Source: fixtureSource, Author: DefaultBotLogin, BotBaseIsTip: true}
		l.headBound(&opts)
		return runGate(t, opts)
	}
	without, with := []string{"1.22"}, []string{"1.22", line}

	// The second change, on a base that no longer holds the record.
	second := change(t, without, with, func(l *botLab) ApprovalRecord {
		return recordApproval(id, line, ApprovalBaseAbsent, recordDigest(t, l.head, id))
	})
	requireAdmittedButUnsplit(t, second)

	for name, rec := range map[string]func(l *botLab) ApprovalRecord{
		"no approval": nil,
		"a bot key approves the removal": func(l *botLab) ApprovalRecord {
			return removalApproval(id, line, recordDigest(t, l.base, id))
		},
	} {
		t.Run(name, func(t *testing.T) {
			first := change(t, with, without, rec)
			if len(failedChecks(first)) == 0 {
				t.Fatalf("the removal passes the gate, and a later change adds a bot's record for the line")
			}
			for _, c := range first.Changes {
				if c.RuleID == id && c.OK {
					t.Fatalf("admitted: %+v", c)
				}
			}
		})
	}
}

// Every way an owner-reviewed attestation can vanish needs the owner.
func TestReviewedAttestationVanishesOnlyWithTheOwner(t *testing.T) {
	t.Parallel()
	// Line 1.31: the extractor derives an attestation of it, so turning the
	// reviewed one into a mechanical one passes every other check.
	const line = "1.31"
	id := attestationID(line)
	base := []string{"1.22", line}
	ways := map[string]func(t *testing.T, head Tree){
		"removed": func(t *testing.T, head Tree) {
			editPack(t, head, cncfRulesPath, func(p *packDoc) {
				setAttestations(t, p, []map[string]any{reviewedAttestation(t, p, "1.22")})
			})
		},
		"re-keyed to another line": func(t *testing.T, head Tree) {
			editPack(t, head, cncfRulesPath, func(p *packDoc) {
				setAttestations(t, p, []map[string]any{reviewedAttestation(t, p, "1.22"), reviewedAttestation(t, p, "1.25")})
			})
		},
		"section emptied": func(t *testing.T, head Tree) {
			editPack(t, head, cncfRulesPath, func(p *packDoc) { setAttestations(t, p, []map[string]any{}) })
		},
		"section removed": func(t *testing.T, head Tree) {
			editPack(t, head, cncfRulesPath, func(p *packDoc) { delete(p.fields, "lineAttestations") })
		},
		"pack file removed": func(t *testing.T, head Tree) {
			if err := os.Remove(filepath.Join(head.Root, filepath.FromSlash(cncfRulesPath))); err != nil {
				t.Fatal(err)
			}
		},
		"turned mechanical": func(t *testing.T, head Tree) {
			editPack(t, head, cncfRulesPath, func(p *packDoc) {
				setAttestations(t, p, []map[string]any{reviewedAttestation(t, p, "1.22"), derivedAttestation(t, line)})
			})
		},
	}
	for name, vanish := range ways {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, head := attestedTrees(t, base, base, nil)
			vanish(t, head)
			r := runGate(t, Options{Base: b, Head: head, Source: fixtureSource, Author: DefaultBotLogin})
			c := change(t, r, id)
			if c.OK || len(failedChecks(r)) == 0 {
				t.Fatalf("admitted without the owner: %+v", c)
			}
		})
	}
}

func TestReviewedAttestationRemovalApproval(t *testing.T) {
	t.Parallel()
	const line = "1.25"
	id := attestationID(line)
	key := newApprovalKey(t)
	setup := func(t *testing.T) (Tree, Tree) {
		b, head := attestedTrees(t, []string{"1.22", line}, []string{"1.22"}, nil)
		key.pinBoth(t, b, head, "airstand")
		return b, head
	}
	run := func(t *testing.T, b, head Tree) *Report {
		return runGate(t, Options{Base: b, Head: head, Author: DefaultBotLogin})
	}
	t.Run("the owner approves the removal", func(t *testing.T) {
		b, head := setup(t)
		writeFile(t, approvalPath(head, id), key.sign(t, removalApproval(id, line, recordDigest(t, b, id))))
		r := run(t, b, head)
		requireAdmittedButUnsplit(t, r)
		if c := change(t, r, id); c.Class != ClassTightening || c.Proof != ProofApproval {
			t.Fatalf("removal %+v", c)
		}
		// The kill switch does not keep a withdrawal out.
		writeFile(t, filepath.Join(head.Root, filepath.FromSlash(DefaultLayout().PausePath)), []byte("paused\n"))
		if c := change(t, run(t, b, head), id); !c.OK {
			t.Fatalf("paused: %+v", c)
		}
	})
	for name, rec := range map[string]func(base string) ApprovalRecord{
		"another base": func(string) ApprovalRecord { return removalApproval(id, line, CandidateDigest([]byte("other"))) },
		"an approval of adding the record": func(base string) ApprovalRecord {
			return recordApproval(id, line, ApprovalBaseAbsent, base)
		},
		"an approval of changing the record": func(base string) ApprovalRecord {
			return recordApproval(id, line, base, CandidateDigest([]byte("other")))
		},
		"older than the approval age": func(base string) ApprovalRecord {
			r := removalApproval(id, line, base)
			r.DecidedAt = rfc(gateNow.Add(-MaxApprovalAge - time.Hour))
			return r
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, head := setup(t)
			writeFile(t, approvalPath(head, id), key.sign(t, rec(recordDigest(t, b, id))))
			r := run(t, b, head)
			requireFail(t, r, attestationRemovalRefusal)
			if c := change(t, r, id); c.OK {
				t.Fatalf("admitted: %+v", c)
			}
		})
	}
	t.Run("a removal approval the base already holds", func(t *testing.T) {
		b, head := setup(t)
		signed := key.sign(t, removalApproval(id, line, recordDigest(t, b, id)))
		writeFile(t, approvalPath(b, id), signed)
		writeFile(t, approvalPath(head, id), signed)
		requireFail(t, run(t, b, head), attestationRemovalRefusal)
	})
	// Re-derivation keeps a mechanical attestation current, so its removal
	// stays a withdrawal that needs no approval.
	t.Run("a mechanical attestation", func(t *testing.T) {
		b, head := attestedTrees(t, []string{"1.22"}, []string{"1.22"}, nil)
		editPack(t, b, cncfRulesPath, func(p *packDoc) {
			setAttestations(t, p, []map[string]any{reviewedAttestation(t, p, "1.22"), derivedAttestation(t, "1.31")})
		})
		r := run(t, b, head)
		requireAdmittedButUnsplit(t, r)
		if c := change(t, r, attestationID("1.31")); c.Class != ClassTightening || c.Proof != ProofNoneRequired {
			t.Fatalf("removal %+v", c)
		}
	})
}

// The owner signs a removal with the same command as any other attestation
// approval; a removal of nothing and of a mechanical record have none.
func TestSignAttestationRemoval(t *testing.T) {
	t.Parallel()
	const line = "1.25"
	id := attestationID(line)
	b, head := attestedTrees(t, []string{"1.22", line}, []string{"1.22"}, nil)
	read := func(tr Tree) []byte {
		raw, err := os.ReadFile(filepath.Join(tr.Root, filepath.FromSlash(cncfRulesPath)))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	spec := DefaultLayout().Packs[0]
	s, err := AttestationApprovalSubject(spec, read(b), read(head), id)
	if err != nil {
		t.Fatal(err)
	}
	if s.Candidate != nil || s.Base == nil || CandidateDigest(s.Candidate) != CandidateDigest(nil) || s.BaseDigest() != recordDigest(t, b, id) {
		t.Fatalf("subject %+v", s)
	}
	if _, err := AttestationApprovalSubject(spec, read(head), read(head), id); err == nil {
		t.Fatal("a removal of a record the base does not hold")
	}
	mechanical, without := attestedTrees(t, []string{"1.22"}, []string{"1.22"}, nil)
	editPack(t, mechanical, cncfRulesPath, func(p *packDoc) {
		setAttestations(t, p, []map[string]any{reviewedAttestation(t, p, "1.22"), derivedAttestation(t, "1.31")})
	})
	if _, err := AttestationApprovalSubject(spec, read(mechanical), read(without), attestationID("1.31")); err == nil {
		t.Fatal("a mechanical removal has an approval")
	}
}
