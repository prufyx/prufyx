// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// What only the owner signs: a line attestation and a gate file. A bot key
// may name the kinds in the pinned key file and signs neither.

const (
	noBotAttestation = "no approval-bot key signs kind lineAttestation"
	noBotGatePaths   = "no approval-bot key signs kind gatePaths"
	noBotRule        = "no approval-bot key signs kind rule: a reviewed rule is the owner's"
)

// An attestation the owner signed leaves the pack without a signature, and the
// next change finds no record for the line. A bot key may not fill the gap, so
// two changes get nothing that one change does not.
func TestBotCannotReplaceAnOwnerAttestationInTwoChanges(t *testing.T) {
	t.Parallel()
	// pack returns a tree whose attestations are the reviewed one of 1.22
	// plus extra's.
	pack := func(t *testing.T, extra func(p *packDoc) map[string]any) Tree {
		t.Helper()
		_, tr := attestedTrees(t, []string{"1.22"}, []string{"1.22"}, func(p *packDoc, atts []map[string]any) []map[string]any {
			if extra != nil {
				atts = append(atts, extra(p))
			}
			return atts
		})
		return tr
	}
	// passes requires the change from base to head to need no signature.
	passes := func(t *testing.T, base, head Tree) {
		t.Helper()
		requireAdmittedButUnsplit(t, runGate(t, Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin}))
	}
	// add signs the record of line that head adds to base.
	add := func(t *testing.T, base, head Tree, line string, bot bool) *Report {
		t.Helper()
		l := newBotLab(t)
		l.base, l.head = base, head
		l.pin()
		id := attestationID(line)
		rec := recordApproval(id, line, ApprovalBaseAbsent, recordDigest(t, head, id))
		if bot {
			rec.Identity, rec.CandidateID = botA, "pr-42-"+testParentSHA
			l.both(head, l.bot, rec)
		} else {
			rec.Identity = obOwner
			l.approve(head, l.owner, rec)
		}
		opts := Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin, BotBaseIsTip: true}
		l.headBound(&opts)
		return runGate(t, opts)
	}
	reviewed := func(line string) func(*packDoc) map[string]any {
		return func(p *packDoc) map[string]any { return reviewedAttestation(t, p, line) }
	}
	otherText := func(line string) func(*packDoc) map[string]any {
		return func(p *packDoc) map[string]any {
			a := reviewedAttestation(t, p, line)
			a["evidence"].(map[string]any)["validUntil"] = rfc(gateNow.Add(40 * day))
			return a
		}
	}
	mechanical := func(*packDoc) map[string]any { return derivedAttestation(t, "1.31") }

	for name, tc := range map[string]struct {
		line    string
		between []func(*packDoc) map[string]any // the states after the owner's record
		added   func(*packDoc) map[string]any
	}{
		"the same text":                  {"1.25", []func(*packDoc) map[string]any{nil}, reviewed("1.25")},
		"another text":                   {"1.25", []func(*packDoc) map[string]any{nil}, otherText("1.25")},
		"a mechanical record in between": {"1.31", []func(*packDoc) map[string]any{mechanical, nil}, reviewed("1.31")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base := pack(t, reviewed(tc.line))
			for _, state := range tc.between {
				next := pack(t, state)
				passes(t, base, next)
				base = next
			}
			r := add(t, base, pack(t, tc.added), tc.line, true)
			requireFail(t, r, noBotAttestation)
			if c := change(t, r, attestationID(tc.line)); c.OK {
				t.Fatalf("admitted: %+v", c)
			}
		})
		t.Run(name+", owner signature (control)", func(t *testing.T) {
			t.Parallel()
			r := add(t, pack(t, nil), pack(t, tc.added), tc.line, false)
			requireAdmittedButUnsplit(t, r)
			if c := change(t, r, attestationID(tc.line)); c.Proof != ProofApproval {
				t.Fatalf("proof %q", c.Proof)
			}
		})
	}
}

func TestBotSignsNoGateFile(t *testing.T) {
	t.Parallel()
	const subprojects = "cli/internal/cncfcheck/data/cncf-subprojects.json"
	for name, edit := range map[string]func(t *testing.T, head Tree){
		"a change of the sub-projects file": nil,
		"a deletion of the sub-projects file": func(t *testing.T, head Tree) {
			if err := os.Remove(filepath.Join(head.Root, filepath.FromSlash(subprojects))); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newGatePathFixture(t, subprojects)
			if edit != nil {
				edit(t, f.head)
			}
			l := newBotLab(t)
			l.base, l.head = f.base, f.head
			l.pin()
			subject, _, err := GatePathsApprovalSubject(l.layout, l.base, l.head, "pr-42")
			if err != nil {
				t.Fatal(err)
			}
			l.both(l.head, l.gate, ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: CandidateDigest(subject.Candidate), CandidateID: "pr-42", DecidedAt: rfc(gateNow.Add(-time.Hour)),
				Decision: "approve", Identity: botG, Pack: GatePathsPack, RuleID: "pr-42", Scope: GatePathsScope, Subject: ApprovalSubjectGatePaths})
			r := runGate(t, Options{Base: l.base, Head: l.head, CandidateID: "pr-42", BotBaseIsTip: true})
			requireGatePathFail(t, r)
			requireFail(t, r, noBotGatePaths)
		})
	}
	// The owner took a row out of the authority file; nothing remembers it, so
	// the row the bot would append back is like any other.
	t.Run("a row the owner took out of the authority file", func(t *testing.T) {
		t.Parallel()
		s := botFreeSlugs(t)
		kept := rowOf("a-base", "o/a-base")
		botRowsCase{
			baseAuth: authFile(kept),
			headAuth: sortedAuthFile(kept, rowOf(s[0], "o/"+s[0])),
		}.mustFail(t, noBotGatePaths)
	})
}

// pinnedKeysDigest is the digest the gate is configured with for the tree's
// key file.
func pinnedKeysDigest(t *testing.T, tr Tree) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(tr.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath)))
	if err != nil {
		t.Fatal(err)
	}
	return ApprovalKeysDigest(raw)
}

// A base file that cannot be read may hold a bot batch, so it is not removed.
func TestUnreadableBatchFileIsNeverRemoved(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	signer := f.pinBot(t, "2027-01-01T00:00:00Z")
	name, raw := botBaseBatch(t, f, signer, "ob-20260926-1", 2, gateNow.Add(-BotOnboardingWindow))
	for file, content := range map[string][]byte{
		"ob-20260901-1.json": []byte("{"),
		name:                 append(raw, '{'),
	} {
		f.writeBatch(t, f.base, file, content)
		opts := Options{Base: f.base, Head: f.head, Layout: DefaultLayout(), Now: gateNow.Add(400 * day), ApprovalKeysDigest: pinnedKeysDigest(t, f.base)}
		if why := onboardingPathReason(opts, DefaultLayout().Onboarding.Dir+"/"+file, nil); why == "" {
			t.Errorf("%s: a file that cannot be read was removable", file)
		}
	}
}

// The owner undoes a bot batch from its file, so no change removes one; a
// batch the owner signed still goes after its retention. The owner's key over
// a record that names no owner is not the owner's batch.
func TestBotBatchFileIsNeverRemoved(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ botKey, ownerRecord, removable bool }{
		"a bot batch":                       {botKey: true},
		"an owner batch":                    {ownerRecord: true, removable: true},
		"an owner key, a record of the bot": {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOnboardingFixture(t)
			signer := f.pinBot(t, "2027-01-01T00:00:00Z")
			if !tc.botKey {
				signer = f.key
			}
			decided := gateNow.Add(-BotOnboardingWindow)
			file, raw := botBaseBatch(t, f, signer, "ob-20260926-1", 2, decided)
			if tc.ownerRecord {
				rec := spread(t, f.record(t), 2, OnboardingKindNew)
				rec.BatchID, rec.DecidedAt, rec.NotAfter = "ob-20260926-1", rfc(decided), rfc(decided.Add(MaxOnboardingValidity))
				raw = signer.signOnboarding(t, rec)
			}
			f.writeBatch(t, f.base, file, raw)
			opts := Options{Base: f.base, Head: f.head, Layout: DefaultLayout(), Now: gateNow.Add(400 * day), ApprovalKeysDigest: pinnedKeysDigest(t, f.base)}
			p := DefaultLayout().Onboarding.Dir + "/" + file
			why := onboardingPathReason(opts, p, nil)
			if tc.removable != (why == "") {
				t.Fatalf("removal: %q", why)
			}
			// Without the configured digest nobody is known to be the owner.
			opts.ApprovalKeysDigest = ""
			if why := onboardingPathReason(opts, p, nil); why == "" {
				t.Fatal("removed with no pinned key file")
			}
		})
	}
}
